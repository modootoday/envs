//! The only place that differs by operating system: private file modes and file identity.
//! Elsewhere the privacy of a file rests on the user's profile directory and its ACLs.

use std::fs::{DirBuilder, Metadata, OpenOptions};

/// New files readable and writable by the owner only.
pub fn private_file(options: &mut OpenOptions) -> &mut OpenOptions {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600)
    }
    #[cfg(not(unix))]
    {
        options
    }
}

/// New directories usable by the owner only.
pub fn private_dir(builder: &mut DirBuilder) -> &mut DirBuilder {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700)
    }
    #[cfg(not(unix))]
    {
        builder
    }
}

/// True when group or other may use the file or directory.
#[must_use]
pub fn open_to_others(meta: &Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o077 != 0
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        false
    }
}

/// Makes a rename inside `dir` durable. Only Unix needs, and allows, opening a directory
/// for this; elsewhere the rename itself is the last step.
///
/// # Errors
/// When the directory cannot be opened or synced.
pub fn sync_dir(dir: &std::path::Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::fs::File::open(dir)?.sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Ok(())
    }
}

/// Device and inode where the system has them, so a path can be checked to still name the
/// same file; elsewhere the caller re-reads the header instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileId(Option<(u64, u64)>);

/// Removes `path` only while it still names the file `id`, so a file put there since is
/// kept. Without an id (not unix) every id compares equal: what is there is removed.
pub(crate) fn remove_if_same(path: &std::path::Path, id: FileId) -> std::io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if FileId::of(&meta) == id => std::fs::remove_file(path),
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

impl FileId {
    #[must_use]
    pub fn of(meta: &Metadata) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Self(Some((meta.dev(), meta.ino())))
        }
        #[cfg(not(unix))]
        {
            let _ = meta;
            Self(None)
        }
    }
}
