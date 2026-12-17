//! The report digests: per source, over sorted names and value digests, computed the same way
//! from the version 4 items and from the written version 5 catalog. No value leaves here.

use envs_core::op::State;
use envs_crypto::kdf::sha256;

use super::ImportError;
use crate::file::Catalog;
use crate::keys::Keys;
use crate::read;
use crate::replay::CatalogState;

/// Count and digest of one source or set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Digest {
    pub count: usize,
    pub sha256: [u8; 32],
}

/// `current`: the keys at the pointer release. `history`: every imported version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Digests {
    pub current: Digest,
    pub history: Digest,
}

fn lp(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

/// Collects `(name, release, value digest)` and digests them sorted.
#[derive(Debug, Default)]
pub(crate) struct Collector {
    current: Vec<(String, [u8; 32])>,
    history: Vec<(String, u64, [u8; 32])>,
}

impl Collector {
    pub fn add(&mut self, name: &str, release: u64, value: &[u8], at_pointer: bool) {
        let value_digest = sha256(value);
        if at_pointer {
            self.current.push((name.to_owned(), value_digest));
        }
        self.history.push((name.to_owned(), release, value_digest));
    }

    pub fn finish(mut self) -> Digests {
        self.current.sort();
        self.history.sort();
        let mut cur = b"envs:import-v4:current".to_vec();
        for (name, value) in &self.current {
            lp(&mut cur, name.as_bytes());
            cur.extend_from_slice(value);
        }
        let mut all = b"envs:import-v4:history".to_vec();
        for (name, release, value) in &self.history {
            lp(&mut all, name.as_bytes());
            all.extend_from_slice(&release.to_be_bytes());
            all.extend_from_slice(value);
        }
        Digests {
            current: Digest {
                count: self.current.len(),
                sha256: sha256(&cur),
            },
            history: Digest {
                count: self.history.len(),
                sha256: sha256(&all),
            },
        }
    }
}

const BAD: ImportError = ImportError::Verify("an imported version does not read back as written");

/// Reads back every version of the set `set_name` from a verified state and its file, and
/// checks names, origins, states and the `current` alias on the way.
pub(crate) fn v5_side(
    state: &CatalogState,
    catalog: &Catalog,
    keys: &Keys<'_>,
    set_name: &str,
    file_sha256: &str,
    pointer: Option<u64>,
) -> Result<Digests, ImportError> {
    let set = state.set_by_name(set_name).ok_or(BAD)?;
    let mut out = Collector::default();
    for secret in state.secrets.values().filter(|s| s.set_id == set.id) {
        let current = read::aliases(state, keys, secret)
            .map_err(|_| BAD)?
            .get("current")
            .copied();
        let mut name: Option<String> = None;
        let mut saw_pointer = false;
        for version in &secret.versions {
            let p = read::open_version(state, catalog, keys, secret, version.number)
                .map_err(|_| BAD)?;
            let origin = p.origin.as_ref().ok_or(BAD)?;
            let release: u64 = origin
                .get("release")
                .and_then(|r| r.parse().ok())
                .ok_or(BAD)?;
            let origin_ok = origin.len() == 3
                && origin.get("import").map(String::as_str) == Some("v4")
                && origin.get("file_sha256").map(String::as_str) == Some(file_sha256);
            let at_pointer = Some(release) == pointer;
            let state_ok = if at_pointer {
                version.state == State::Enabled && current == Some(version.number)
            } else {
                version.state == State::Disabled
            };
            let same_name = name.as_deref().is_none_or(|n| n == p.name);
            if !origin_ok || !state_ok || !same_name {
                return Err(BAD);
            }
            name.get_or_insert_with(|| p.name.clone());
            saw_pointer |= at_pointer;
            out.add(&p.name, release, &p.value, at_pointer);
        }
        if current.is_some() && !saw_pointer {
            return Err(BAD);
        }
    }
    Ok(out.finish())
}
