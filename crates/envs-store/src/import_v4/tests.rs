//! The rollback of a failed write: the catalog file and every trust record change it made go,
//! records that existed before stay, and a retry at the same path then opens cleanly.

use std::path::PathBuf;

use envs_crypto::identity::Identity;

use super::{ImportError, Rollback};
use crate::session::Session;
use crate::trust::{TrustRecord, TrustStore, path_key};

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn sorted(mut records: Vec<TrustRecord>) -> Vec<TrustRecord> {
    records.sort_by_key(|r| r.genesis_hash);
    records
}

#[test]
fn a_failed_write_is_undone_and_a_retry_at_the_same_path_opens() {
    let name = envs_crypto::hex::lower(&envs_crypto::random::bytes::<12>().unwrap());
    let dir = Dir(std::env::temp_dir().join(format!("envs-rollback-{name}")));
    std::fs::create_dir_all(&dir.0).unwrap();
    let trust = TrustStore::new(&dir.0.join("trust")).unwrap();
    let id = Identity::generate().unwrap();
    let target = dir.0.join("v5.db");

    // An older catalog once lived at the target path and was deleted; another lives elsewhere.
    drop(Session::create(&target, &id, "old", trust.clone()).unwrap());
    std::fs::remove_file(&target).unwrap();
    drop(Session::create(&dir.0.join("other.db"), &id, "other", trust.clone()).unwrap());
    let before = sorted(trust.all().unwrap());
    assert_eq!(before.len(), 2);

    // The import's write gets past creation and one commit, then fails.
    let mut s = Session::create(&target, &id, "importer", trust.clone()).unwrap();
    s.recovery_add(&id).unwrap();
    let failed = s.state().genesis_hash;
    drop(s);
    let key = path_key(&target).unwrap();
    assert!(
        trust
            .all()
            .unwrap()
            .iter()
            .all(|r| r.genesis_hash == failed || !r.paths.contains(&key))
    );
    let rollback = Rollback {
        path: &target,
        before: before.clone(),
        trust: trust.clone(),
    };
    assert!(matches!(
        rollback.undo(ImportError::Verify("test")),
        ImportError::Verify("test")
    ));
    assert!(!target.exists());
    assert_eq!(sorted(trust.all().unwrap()), before);

    // The retry writes at the same path and reopens it from the path alone.
    let retry = Session::create(&target, &id, "importer", trust.clone()).unwrap();
    let genesis = retry.state().genesis_hash;
    drop(retry);
    let opened = Session::open(&target, trust.clone(), None).unwrap();
    assert_eq!(opened.state().genesis_hash, genesis);
    assert_eq!(trust.all().unwrap().len(), 3);
}
