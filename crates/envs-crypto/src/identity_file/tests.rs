use super::{
    IdentityFile, PLAIN_LEN, Protection, SEALED_LEN, context, encode_plain, encode_sealed,
    seal_with,
};
use crate::identity::Identity;
use crate::kdf::{Argon2Cost, sha256};
use crate::recovery::passphrase_input;
use crate::{CryptoError, Key32, hex};

const PASS: &str = "correct horse battery staple";

fn fixed() -> Identity {
    Identity::from_secrets(
        Key32::from_bytes([0x11; 32]),
        &Key32::from_bytes([0x22; 32]),
    )
    .unwrap()
}

/// Sealed once: every Argon2id call at the writer cost takes a while in a debug build.
fn fixed_sealed() -> Vec<u8> {
    static SEALED: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    SEALED
        .get_or_init(|| {
            seal_with(
                &fixed(),
                &passphrase_input(PASS),
                &[0x33; 16],
                Argon2Cost::WRITE,
                &[0x44; 24],
            )
            .unwrap()
        })
        .clone()
}

#[test]
fn plain_layout_is_fixed_and_round_trips() {
    let id = fixed();
    let bytes = encode_plain(&id);
    assert_eq!(bytes.len(), PLAIN_LEN);
    assert_eq!(&bytes[..8], b"ENVSID\x01\x00");
    assert_eq!(&bytes[8..40], &id.x25519_public());
    assert_eq!(&bytes[40..72], &id.ed25519_public());
    assert_eq!(bytes[72], 0x10);
    assert_eq!(&bytes[73..103], &[0x11; 30]);
    assert_eq!(bytes[103], 0x51);
    assert_eq!(&bytes[104..], &[0x22; 32]);
    // Public keys and digest computed independently with pyca cryptography.
    assert_eq!(
        hex::lower(&bytes[8..40]),
        "7b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f13"
    );
    assert_eq!(
        hex::lower(&bytes[40..72]),
        "a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0"
    );
    assert_eq!(
        hex::lower(&sha256(&bytes)),
        "883bb8db25e5db6de1682fe07e08e2321b7f44d8727dfc5b995948c250711b52"
    );
    let file = IdentityFile::decode(&bytes).unwrap();
    assert_eq!(file.protection(), Protection::Plain);
    assert_eq!(file.open(None).unwrap().fingerprint(), id.fingerprint());
    assert_eq!(
        file.open(Some("ignored")).unwrap().fingerprint(),
        id.fingerprint()
    );
}

#[test]
fn sealed_known_answer_and_open() {
    let bytes = fixed_sealed();
    assert_eq!(bytes.len(), SEALED_LEN);
    assert_eq!(&bytes[..8], b"ENVSID\x01\x01");
    assert_eq!(&bytes[72..88], &[0x33; 16]);
    assert_eq!(&bytes[88..100], &[0, 1, 0, 0, 0, 0, 0, 3, 0, 0, 0, 1]);
    assert_eq!(&bytes[100..110], b"ENVC\x02\x00\x00\x00\x00\x18");
    let mut want = Vec::new();
    want.extend_from_slice(&7u32.to_be_bytes());
    want.extend_from_slice(b"envs:v5");
    want.extend_from_slice(&13u32.to_be_bytes());
    want.extend_from_slice(b"identity-file");
    want.extend_from_slice(&100u32.to_be_bytes());
    want.extend_from_slice(&bytes[..100]);
    assert_eq!(context(&bytes[..100]), want);
    assert_eq!(
        hex::lower(&sha256(&bytes)),
        "8fbef93adf228410097f548b613c119c1e6871e1aae2cb4fad3a6b8f5a86421d"
    );
    let file = IdentityFile::decode(&bytes).unwrap();
    assert_eq!(file.protection(), Protection::Passphrase);
    assert_eq!(
        file.open(Some(PASS)).unwrap().fingerprint(),
        fixed().fingerprint()
    );
    assert_eq!(
        file.open(None).err(),
        Some(CryptoError::Input("this identity file needs a passphrase"))
    );
    assert_eq!(
        file.open(Some("wrong passphrase!!")).err(),
        Some(CryptoError::Auth)
    );
}

#[test]
fn a_new_sealed_file_follows_the_writer_rules() {
    let id = Identity::generate().unwrap();
    assert!(matches!(
        encode_sealed(&id, "too short"),
        Err(CryptoError::Input(_))
    ));
    assert!(matches!(
        encode_sealed(&id, "sixteen chars ok \u{0378}"),
        Err(CryptoError::Input(_))
    ));
    let composed = "caf\u{00E9} caf\u{00E9} caf\u{00E9} x";
    let bytes = encode_sealed(&id, composed).unwrap();
    let file = IdentityFile::decode(&bytes).unwrap();
    let opened = file
        .open(Some("cafe\u{0301} cafe\u{0301} cafe\u{0301} x"))
        .unwrap();
    assert_eq!(opened.fingerprint(), id.fingerprint());
}

#[test]
fn layout_errors_are_refused_before_any_key_work() {
    let plain = encode_plain(&fixed()).to_vec();
    let sealed = fixed_sealed();
    let mut cases: Vec<(Vec<u8>, &str)> = Vec::new();
    let mut magic = plain.clone();
    magic[0] = b'X';
    cases.push((magic, "magic"));
    let mut version = plain.clone();
    version[6] = 2;
    cases.push((version, "version 2"));
    let mut kind = plain.clone();
    kind[7] = 2;
    cases.push((kind, "kind 2"));
    let mut sealed_as_plain = sealed.clone();
    sealed_as_plain[7] = 0;
    cases.push((sealed_as_plain, "plain kind at sealed length"));
    let mut plain_as_sealed = plain.clone();
    plain_as_sealed[7] = 1;
    cases.push((plain_as_sealed, "sealed kind at plain length"));
    let mut long = plain.clone();
    long.push(0);
    cases.push((long, "trailing byte"));
    cases.push((plain[..PLAIN_LEN - 1].to_vec(), "short"));
    cases.push((Vec::new(), "empty"));
    for (bytes, what) in cases {
        assert!(
            matches!(IdentityFile::decode(&bytes), Err(CryptoError::Format(_))),
            "{what}"
        );
    }
}

#[test]
fn costs_outside_the_bounds_are_refused_before_argon2() {
    let sealed = fixed_sealed();
    for (at, value) in [
        (88, 65_535u32),
        (88, 1_048_577),
        (92, 2),
        (92, 17),
        (96, 0),
        (96, 5),
    ] {
        let mut bytes = sealed.clone();
        bytes[at..at + 4].copy_from_slice(&value.to_be_bytes());
        let file = IdentityFile::decode(&bytes).unwrap();
        assert!(
            matches!(file.open(Some(PASS)), Err(CryptoError::Params(_))),
            "offset {at} value {value}"
        );
    }
}

#[test]
fn tampered_files_do_not_open() {
    let sealed = fixed_sealed();
    for at in [8, 72, 100, 110, SEALED_LEN - 1] {
        let mut bytes = sealed.clone();
        bytes[at] ^= 1;
        let file = IdentityFile::decode(&bytes).unwrap();
        assert_eq!(
            file.open(Some(PASS)).err(),
            Some(CryptoError::Auth),
            "byte {at}"
        );
    }
    let plain = encode_plain(&fixed()).to_vec();
    for at in [8, 40, 72, 104] {
        let mut bytes = plain.clone();
        bytes[at] ^= 1;
        let file = IdentityFile::decode(&bytes).unwrap();
        assert_eq!(file.open(None).err(), Some(CryptoError::Auth), "byte {at}");
    }
}

#[test]
fn an_unclamped_x25519_secret_is_refused_though_it_names_the_same_key() {
    let plain = encode_plain(&fixed()).to_vec();
    for (at, bit) in [(72, 1), (72, 4), (103, 0x80), (103, 0x40)] {
        let mut bytes = plain.clone();
        bytes[at] ^= bit;
        let file = IdentityFile::decode(&bytes).unwrap();
        assert_eq!(file.open(None).err(), Some(CryptoError::Auth), "{at} {bit}");
    }
    let opened = IdentityFile::decode(&plain).unwrap().open(None).unwrap();
    assert_eq!(encode_plain(&opened).as_slice(), plain.as_slice());
}

#[test]
fn debug_never_shows_secrets() {
    let bytes = encode_plain(&fixed());
    let shown = format!("{:?}", IdentityFile::decode(&bytes).unwrap());
    assert!(shown.contains("[redacted]"));
    assert!(!shown.contains("17, 17"));
    assert!(!shown.contains("34, 34"));
}

mod disk {
    use super::{encode_plain, fixed, fixed_sealed};
    use crate::identity_file::{FileError, Protection, load, save};
    use std::path::PathBuf;

    struct Temp(PathBuf);

    impl Temp {
        fn new(tag: &str) -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let dir = std::env::temp_dir().join(format!(
                "envs-identity-{tag}-{}-{nanos}",
                std::process::id()
            ));
            Self(dir)
        }
    }

    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn save_creates_private_files_once_and_load_reads_them() {
        let t = Temp::new("save");
        let path = t.0.join("keys").join("id");
        save(&path, &encode_plain(&fixed()), false).unwrap();
        assert!(matches!(
            save(&path, &encode_plain(&fixed()), false),
            Err(FileError::Exists)
        ));
        let file = load(&path, false).unwrap();
        assert_eq!(file.protection(), Protection::Plain);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
            let dir = std::fs::metadata(path.parent().unwrap()).unwrap();
            assert_eq!(dir.permissions().mode() & 0o777, 0o700);
        }
        assert!(matches!(
            save(&t.0.join("bad"), b"ENVSID", false),
            Err(FileError::Crypto(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn plain_files_in_shared_places_are_refused_unless_forced() {
        use std::fs::{Permissions, set_permissions};
        use std::os::unix::fs::PermissionsExt;
        let t = Temp::new("shared");
        let dir = t.0.join("shared");
        std::fs::create_dir_all(&dir).unwrap();
        set_permissions(&dir, Permissions::from_mode(0o755)).unwrap();
        let path = dir.join("id");
        assert!(matches!(
            save(&path, &encode_plain(&fixed()), false),
            Err(FileError::NotPrivate(_))
        ));
        assert!(!path.exists());
        save(&dir.join("sealed"), &fixed_sealed(), false).unwrap();
        assert!(load(&dir.join("sealed"), false).is_ok());
        save(&path, &encode_plain(&fixed()), true).unwrap();
        assert!(matches!(load(&path, false), Err(FileError::NotPrivate(_))));
        assert!(load(&path, true).is_ok());

        set_permissions(&dir, Permissions::from_mode(0o700)).unwrap();
        assert!(load(&path, false).is_ok());
        set_permissions(&path, Permissions::from_mode(0o640)).unwrap();
        assert!(matches!(load(&path, false), Err(FileError::NotPrivate(_))));
        set_permissions(&path, Permissions::from_mode(0o600)).unwrap();

        let link = dir.join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(matches!(load(&link, false), Err(FileError::NotPrivate(_))));
        assert!(load(&link, true).is_ok());
    }

    #[test]
    fn oversized_and_foreign_files_are_refused() {
        let t = Temp::new("foreign");
        std::fs::create_dir_all(&t.0).unwrap();
        let path = t.0.join("big");
        let mut big = fixed_sealed();
        big.push(0);
        std::fs::write(&path, &big).unwrap();
        assert!(matches!(load(&path, true), Err(FileError::Crypto(_))));
        assert!(matches!(
            load(&t.0, true),
            Err(FileError::Io(_) | FileError::Crypto(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn a_fifo_is_refused_before_it_is_opened() {
        let t = Temp::new("fifo");
        std::fs::create_dir_all(&t.0).unwrap();
        let fifo = t.0.join("identity");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(made.success());
        let link = t.0.join("link");
        std::os::unix::fs::symlink(&fifo, &link).unwrap();
        for path in [&fifo, &link] {
            for forced in [false, true] {
                assert!(matches!(
                    load(path, forced),
                    Err(FileError::Crypto(crate::CryptoError::Format(_)))
                ));
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn the_owner_rule_compares_with_the_user_running_envs() {
        use crate::identity_file::disk::{effective_uid, owner_problem};
        use std::os::unix::fs::MetadataExt;
        assert_eq!(owner_problem(1000, 1000, 1000), None);
        assert_eq!(
            owner_problem(0, 1000, 1000),
            Some("the file is owned by another user")
        );
        assert_eq!(
            owner_problem(1000, 1000, 0),
            Some("its directory is owned by another user")
        );
        let t = Temp::new("owner");
        std::fs::create_dir_all(&t.0).unwrap();
        let probe = t.0.join("probe");
        std::fs::write(&probe, b"x").unwrap();
        let mine = std::fs::metadata(&probe).unwrap().uid();
        assert_eq!(effective_uid().unwrap(), mine);
    }

    #[cfg(unix)]
    #[test]
    fn a_missing_probe_directory_is_named_and_fails_closed() {
        use crate::identity_file::disk::{FileError, effective_uid_in};
        let t = Temp::new("probe");
        let missing = t.0.join("missing");
        let err = effective_uid_in(&missing).unwrap_err();
        assert!(matches!(&err, FileError::UidProbe(dir) if *dir == missing));
        assert!(err.to_string().contains("set TMPDIR"));
        std::fs::create_dir_all(&t.0).unwrap();
        effective_uid_in(&t.0).unwrap();
        assert_eq!(std::fs::read_dir(&t.0).unwrap().count(), 0);
    }
}
