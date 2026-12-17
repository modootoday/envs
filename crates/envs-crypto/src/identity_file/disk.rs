//! Identity files on disk: exclusive creation with private modes, and the private-location
//! check that a plain file must pass (identity-v1 section 5).

use std::fmt;
use std::fs::{self, DirBuilder, File, Metadata, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

use zeroize::Zeroizing;

use super::{IdentityFile, Protection, SEALED_LEN};
use crate::CryptoError;

#[derive(Debug)]
pub enum FileError {
    Io(std::io::Error),
    Crypto(CryptoError),
    /// A plain identity file would sit, or sits, where others can reach it.
    NotPrivate(&'static str),
    /// Writers never replace a file.
    Exists,
}

impl fmt::Display for FileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "identity file: {e}"),
            Self::Crypto(e) => write!(f, "identity file: {e}"),
            Self::NotPrivate(why) => write!(f, "a plain identity file is refused here: {why}"),
            Self::Exists => f.write_str("the identity file path already exists"),
        }
    }
}

impl std::error::Error for FileError {}

impl From<std::io::Error> for FileError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<CryptoError> for FileError {
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e)
    }
}

#[cfg(unix)]
fn mode_open_to_others(meta: &Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o077 != 0
}

#[cfg(unix)]
fn same_owner(a: &Metadata, b: &Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    a.uid() == b.uid()
}

#[cfg(unix)]
fn same_file(a: &Metadata, b: &Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    a.dev() == b.dev() && a.ino() == b.ino()
}

fn parent_of(path: &Path) -> &Path {
    match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    }
}

/// The directory test of section 5; without Unix modes there is nothing this code can read.
fn check_dir(dir: &Path) -> Result<Metadata, FileError> {
    let meta = fs::metadata(dir)?;
    #[cfg(unix)]
    if mode_open_to_others(&meta) {
        return Err(FileError::NotPrivate(
            "its directory grants access to group or other",
        ));
    }
    Ok(meta)
}

/// The file tests of section 5, on the file as opened, against its directory.
fn check_file(link: &Metadata, opened: &Metadata, dir: &Metadata) -> Result<(), FileError> {
    if link.file_type().is_symlink() {
        return Err(FileError::NotPrivate("the path is a symbolic link"));
    }
    #[cfg(unix)]
    {
        if !same_file(link, opened) {
            return Err(FileError::NotPrivate(
                "the file changed while it was opened",
            ));
        }
        if mode_open_to_others(opened) {
            return Err(FileError::NotPrivate(
                "the file grants access to group or other",
            ));
        }
        if !same_owner(opened, dir) {
            return Err(FileError::NotPrivate(
                "the file and its directory have different owners",
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = (opened, dir);
    Ok(())
}

fn private_options(options: &mut OpenOptions) -> &mut OpenOptions {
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

fn private_dirs(builder: &mut DirBuilder) -> &mut DirBuilder {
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

fn sync_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        File::open(dir)?.sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Ok(())
    }
}

/// Writes `bytes` to a new file at `path`, mode 0600, creating missing directories with mode
/// 0700. A plain file is refused in a directory that is not private unless `force_plain`.
///
/// # Errors
/// `Exists` when the path exists, `NotPrivate` as above, `Io` for any file error.
pub fn save(path: &Path, bytes: &[u8], force_plain: bool) -> Result<(), FileError> {
    if fs::symlink_metadata(path).is_ok() {
        return Err(FileError::Exists);
    }
    let decoded = IdentityFile::decode(bytes)?;
    let dir = parent_of(path);
    private_dirs(DirBuilder::new().recursive(true)).create(dir)?;
    if decoded.protection() == Protection::Plain && !force_plain {
        check_dir(dir)?;
    }
    let mut file = match private_options(OpenOptions::new().write(true).create_new(true)).open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Err(FileError::Exists),
        Err(e) => return Err(e.into()),
    };
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    if let Err(e) = written {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(e.into());
    }
    sync_dir(dir)?;
    Ok(())
}

/// Reads and decodes the identity file at `path`. A plain file must pass the private-location
/// check of section 5 unless `force_plain`; a sealed one is protected by its passphrase.
///
/// # Errors
/// `NotPrivate`, `Crypto` for a file that does not decode, `Io` for any file error.
pub fn load(path: &Path, force_plain: bool) -> Result<IdentityFile, FileError> {
    let link = fs::symlink_metadata(path)?;
    let file = File::open(path)?;
    let opened = file.metadata()?;
    if !opened.is_file() {
        return Err(FileError::Crypto(CryptoError::Format(
            "an identity file must be a regular file",
        )));
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(SEALED_LEN + 1));
    (&file)
        .take(u64::try_from(SEALED_LEN + 1).unwrap_or(u64::MAX))
        .read_to_end(&mut bytes)?;
    let decoded = IdentityFile::decode(&bytes)?;
    if decoded.protection() == Protection::Plain && !force_plain {
        let dir = check_dir(parent_of(path))?;
        check_file(&link, &opened, &dir)?;
    }
    Ok(decoded)
}
