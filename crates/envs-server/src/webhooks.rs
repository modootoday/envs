//! Bounded non-blocking webhook dispatcher with SSRF re-validation and HMAC-SHA256 signing (§7).

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use serde_json::Value;

use envs_crypto::Key32;

use crate::control::{
    append_audit, list_webhooks_for_event, new_uuid_v7_string, unseal_webhook_secret,
};
use crate::error::{ServerError, format_utc_rfc3339_ms, now_utc_ms};
use crate::outbound::OutboundHttp;
use crate::protocol::sign_webhook;
use crate::storage::ControlDb;

const WEBHOOK_QUEUE_CAP: usize = 256;
const WEBHOOK_WORKERS: usize = 2;
const WEBHOOK_MAX_ATTEMPTS: u32 = 3;
const MAX_WEBHOOK_RESP_BYTES: usize = 16 * 1024;
const WEBHOOK_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug)]
struct WebhookJob {
    catalog_id: String,
    webhook_id: String,
    event_id: String,
    event_type: &'static str,
    url: String,
    secret_enc: Vec<u8>,
    body_bytes: Vec<u8>,
}

/// Asynchronous bounded webhook dispatcher shared by `HubApp`.
#[derive(Debug)]
pub struct WebhookDispatcher {
    control_db: Arc<ControlDb>,
    sender: Mutex<Option<SyncSender<WebhookJob>>>,
    shutdown: Arc<AtomicBool>,
    wake_lock: Arc<Mutex<()>>,
    wake_cv: Arc<Condvar>,
    workers: Mutex<Vec<JoinHandle<()>>>,
    dropped_count: Arc<AtomicU64>,
}

impl WebhookDispatcher {
    /// Spawns `WEBHOOK_WORKERS` background threads consuming a bounded queue of size `256`.
    ///
    /// # Errors
    /// Returns `ServerError::Internal` if spawning worker threads fails.
    pub fn start(
        control_db: Arc<ControlDb>,
        hub_seed: &Key32,
        outbound: &Arc<dyn OutboundHttp>,
        retry_base_delay: Duration,
    ) -> Result<Self, ServerError> {
        let (tx, rx) = sync_channel::<WebhookJob>(WEBHOOK_QUEUE_CAP);
        let shared_rx = Arc::new(Mutex::new(rx));
        let shutdown = Arc::new(AtomicBool::new(false));
        let wake_lock = Arc::new(Mutex::new(()));
        let wake_cv = Arc::new(Condvar::new());
        let mut workers = Vec::with_capacity(WEBHOOK_WORKERS);

        for idx in 0..WEBHOOK_WORKERS {
            let rx_clone = Arc::clone(&shared_rx);
            let db_clone = Arc::clone(&control_db);
            let out_clone = Arc::clone(outbound);
            let seed_clone = hub_seed.clone();
            let stop_clone = Arc::clone(&shutdown);
            let lock_clone = Arc::clone(&wake_lock);
            let cv_clone = Arc::clone(&wake_cv);
            let handle = thread::Builder::new()
                .name(format!("envs-webhook-{idx}"))
                .spawn(move || {
                    let ctx = WorkerCtx {
                        control_db: db_clone,
                        hub_seed: seed_clone,
                        outbound: out_clone,
                        retry_base_delay,
                        shutdown: stop_clone,
                        wake_lock: lock_clone,
                        wake_cv: cv_clone,
                    };
                    worker_loop(&rx_clone, &ctx);
                })
                .map_err(|e| ServerError::Internal(format!("spawn webhook worker: {e}")))?;
            workers.push(handle);
        }

        Ok(Self {
            control_db,
            sender: Mutex::new(Some(tx)),
            shutdown,
            wake_lock,
            wake_cv,
            workers: Mutex::new(workers),
            dropped_count: Arc::new(AtomicU64::new(0)),
        })
    }

    /// Enqueues subscribed webhook deliveries without blocking the calling HTTP thread.
    pub fn enqueue_event(&self, catalog_id: &str, event_type: &'static str, data: &Value) {
        let Ok(targets) = list_webhooks_for_event(&self.control_db, catalog_id, event_type) else {
            return;
        };
        if targets.is_empty() {
            return;
        }
        let Ok(now_ms) = now_utc_ms() else {
            return;
        };
        let Ok(occurred_at) = format_utc_rfc3339_ms(now_ms) else {
            return;
        };

        for target in targets {
            let Ok(event_id) = new_uuid_v7_string() else {
                continue;
            };
            let payload = serde_json::json!({
                "event_id": event_id,
                "event_type": event_type,
                "catalog_id": catalog_id,
                "occurred_at": occurred_at,
                "data": data,
            });
            let Ok(body_bytes) = serde_json::to_vec(&payload) else {
                continue;
            };
            let job = WebhookJob {
                catalog_id: target.catalog_id.clone(),
                webhook_id: target.webhook_id.clone(),
                event_id,
                event_type,
                url: target.url,
                secret_enc: target.secret_enc,
                body_bytes,
            };
            self.try_enqueue(job);
        }
    }

    fn try_enqueue(&self, job: WebhookJob) {
        let catalog_id = job.catalog_id.clone();
        let webhook_id = job.webhook_id.clone();
        let Ok(guard) = self.sender.lock() else {
            return;
        };
        let Some(tx) = guard.as_ref() else {
            return;
        };
        match tx.try_send(job) {
            Err(TrySendError::Full(_)) => {
                self.dropped_count.fetch_add(1, Ordering::Relaxed);
                if let Ok(ts_ms) = now_utc_ms() {
                    let _ = append_audit(
                        &self.control_db,
                        &catalog_id,
                        "system",
                        "webhook-worker",
                        "webhook.dropped",
                        Some(&webhook_id),
                        503,
                        ts_ms,
                    );
                }
            }
            Ok(()) | Err(TrySendError::Disconnected(_)) => {}
        }
    }

    /// Total number of webhook deliveries dropped due to full bounded queue.
    #[must_use]
    pub fn dropped_count(&self) -> u64 {
        self.dropped_count.load(Ordering::Relaxed)
    }
}

impl Drop for WebhookDispatcher {
    fn drop(&mut self) {
        if let Ok(_wake_guard) = self.wake_lock.lock() {
            self.shutdown.store(true, Ordering::Release);
            self.wake_cv.notify_all();
        } else {
            self.shutdown.store(true, Ordering::Release);
            self.wake_cv.notify_all();
        }
        if let Ok(mut guard) = self.sender.lock() {
            let _ = guard.take();
        }
        if let Ok(mut workers) = self.workers.lock() {
            for handle in workers.drain(..) {
                let _ = handle.join();
            }
        }
    }
}

struct WorkerCtx {
    control_db: Arc<ControlDb>,
    hub_seed: Key32,
    outbound: Arc<dyn OutboundHttp>,
    retry_base_delay: Duration,
    shutdown: Arc<AtomicBool>,
    wake_lock: Arc<Mutex<()>>,
    wake_cv: Arc<Condvar>,
}

fn worker_loop(rx: &Arc<Mutex<Receiver<WebhookJob>>>, ctx: &WorkerCtx) {
    loop {
        let next_job = {
            let Ok(guard) = rx.lock() else {
                return;
            };
            guard.recv().ok()
        };
        let Some(job) = next_job else {
            return;
        };
        if ctx.shutdown.load(Ordering::Acquire) {
            return;
        }
        deliver_job(&job, ctx);
    }
}

fn deliver_job(job: &WebhookJob, ctx: &WorkerCtx) {
    let Ok(secret) = unseal_webhook_secret(
        &ctx.hub_seed,
        &job.catalog_id,
        &job.webhook_id,
        &job.secret_enc,
    ) else {
        record_delivery_audit(&ctx.control_db, job, "webhook.failed", 500);
        return;
    };

    let mut last_status = 503u16;
    for attempt in 0..WEBHOOK_MAX_ATTEMPTS {
        if attempt > 0 && sleep_interruptible(ctx, attempt) {
            return;
        }
        let Ok(now_ms) = now_utc_ms() else {
            return;
        };
        let Ok(ts) = format_utc_rfc3339_ms(now_ms) else {
            return;
        };
        let Ok(sig) = sign_webhook(&secret, &ts, &job.body_bytes) else {
            record_delivery_audit(&ctx.control_db, job, "webhook.failed", 500);
            return;
        };
        let headers = vec![
            ("Content-Type".into(), "application/json".into()),
            ("X-Envs-Webhook-Event".into(), job.event_type.to_owned()),
            ("X-Envs-Webhook-Id".into(), job.event_id.clone()),
            ("X-Envs-Webhook-Timestamp".into(), ts),
            ("X-Envs-Webhook-Signature".into(), sig),
        ];

        match ctx.outbound.post_json(
            &job.url,
            &headers,
            &job.body_bytes,
            MAX_WEBHOOK_RESP_BYTES,
            WEBHOOK_TIMEOUT,
        ) {
            Ok(resp) if (200..300).contains(&resp.status) => {
                record_delivery_audit(&ctx.control_db, job, "webhook.delivered", resp.status);
                return;
            }
            Ok(resp) => {
                last_status = resp.status;
                if (400..500).contains(&resp.status) && resp.status != 429 {
                    break;
                }
            }
            Err(ServerError::SsrfBlocked(_)) => {
                last_status = 400;
                break;
            }
            Err(err) => {
                last_status = err.status_code();
            }
        }
    }
    record_delivery_audit(&ctx.control_db, job, "webhook.failed", last_status);
}

fn sleep_interruptible(ctx: &WorkerCtx, attempt: u32) -> bool {
    let shift = attempt.saturating_sub(1).min(5);
    let delay = ctx.retry_base_delay.saturating_mul(1u32 << shift);
    if delay.is_zero() {
        return ctx.shutdown.load(Ordering::Acquire);
    }
    let Ok(guard) = ctx.wake_lock.lock() else {
        return true;
    };
    if ctx.shutdown.load(Ordering::Acquire) {
        return true;
    }
    let _ = ctx.wake_cv.wait_timeout(guard, delay);
    ctx.shutdown.load(Ordering::Acquire)
}

fn record_delivery_audit(db: &ControlDb, job: &WebhookJob, action: &str, status_code: u16) {
    if let Ok(now_ms) = now_utc_ms() {
        let _ = append_audit(
            db,
            &job.catalog_id,
            "system",
            "webhook-worker",
            action,
            Some(&job.webhook_id),
            status_code,
            now_ms,
        );
    }
}
