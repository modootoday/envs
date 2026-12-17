//! The rollback of a failed write: the catalog file and every trust record change it made go,
//! records that existed before stay, and a retry at the same path then opens cleanly.

use std::path::PathBuf;

use envs_crypto::identity::Identity;

use super::{ImportError, Rollback};
use crate::platform::FileId;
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
        file: FileId::of(&std::fs::symlink_metadata(&target).unwrap()),
        genesis_hash: failed,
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

#[cfg(unix)]
#[test]
fn a_file_replaced_at_the_path_is_left_alone() {
    let name = envs_crypto::hex::lower(&envs_crypto::random::bytes::<12>().unwrap());
    let dir = Dir(std::env::temp_dir().join(format!("envs-rollback-{name}")));
    std::fs::create_dir_all(&dir.0).unwrap();
    let trust = TrustStore::new(&dir.0.join("trust")).unwrap();
    let id = Identity::generate().unwrap();
    let target = dir.0.join("v5.db");
    let s = Session::create(&target, &id, "importer", trust.clone()).unwrap();
    let rollback = Rollback {
        path: &target,
        file: FileId::of(&std::fs::symlink_metadata(&target).unwrap()),
        genesis_hash: s.state().genesis_hash,
        before: Vec::new(),
        trust: trust.clone(),
    };
    drop(s);
    // Made while the original still exists, so the two never share an inode.
    let other = dir.0.join("other");
    std::fs::write(&other, b"someone else").unwrap();
    std::fs::rename(&other, &target).unwrap();
    assert!(matches!(
        rollback.undo(ImportError::Refused),
        ImportError::Refused
    ));
    assert_eq!(std::fs::read(&target).unwrap(), b"someone else");
    assert_eq!(trust.all().unwrap().len(), 0);
}

/// A trust store that refuses every write, unless the tests run with rights that ignore modes.
#[cfg(unix)]
fn read_only_trust(dir: &std::path::Path) -> Option<TrustStore> {
    use std::os::unix::fs::PermissionsExt;
    let trust = TrustStore::new(dir).unwrap();
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o500)).unwrap();
    if std::fs::write(dir.join("probe"), b"").is_ok() {
        return None;
    }
    Some(trust)
}

#[cfg(unix)]
#[test]
fn a_create_refused_by_the_trust_store_leaves_nothing_and_a_retry_works() {
    use std::os::unix::fs::PermissionsExt;
    let name = envs_crypto::hex::lower(&envs_crypto::random::bytes::<12>().unwrap());
    let dir = Dir(std::env::temp_dir().join(format!("envs-create-{name}")));
    std::fs::create_dir_all(&dir.0).unwrap();
    let trust_dir = dir.0.join("trust");
    let Some(trust) = read_only_trust(&trust_dir) else {
        return;
    };
    let id = Identity::generate().unwrap();
    let target = dir.0.join("v5.db");
    assert!(Session::create(&target, &id, "owner", trust.clone()).is_err());
    assert!(!target.exists());
    std::fs::set_permissions(&trust_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(trust.all().unwrap().len(), 0);
    let session = Session::create(&target, &id, "owner", trust.clone()).unwrap();
    let genesis = session.state().genesis_hash;
    drop(session);
    assert_eq!(
        Session::open(&target, trust, None)
            .unwrap()
            .state()
            .genesis_hash,
        genesis
    );
}
