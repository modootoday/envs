//! The user's local state directory, where trust records live (catalog-v5 section 8): never
//! next to a catalog and never in a synced folder.

use std::ffi::OsString;
use std::path::PathBuf;

#[derive(Debug, Default, PartialEq, Eq)]
pub enum StateDir {
    Found(PathBuf),
    #[default]
    Unset,
    /// A relative `ENVS_STATE_DIR` would move the trust records with the working directory.
    Relative,
}

/// `ENVS_STATE_DIR` when set, else the platform's per-user local state directory.
pub fn state_dir(var: impl Fn(&str) -> Option<OsString>) -> StateDir {
    let set = |name: &str| var(name).filter(|v| !v.is_empty()).map(PathBuf::from);
    let absolute = |name: &str| set(name).filter(|d| d.is_absolute());
    if let Some(dir) = set("ENVS_STATE_DIR") {
        if dir.is_absolute() {
            return StateDir::Found(dir);
        }
        return StateDir::Relative;
    }
    let found = if cfg!(windows) {
        absolute("LOCALAPPDATA").map(|dir| dir.join("envs"))
    } else if cfg!(target_os = "macos") {
        absolute("HOME").map(|home| home.join("Library/Application Support/envs"))
    } else if let Some(dir) = absolute("XDG_STATE_HOME") {
        Some(dir.join("envs"))
    } else {
        absolute("HOME").map(|home| home.join(".local/state/envs"))
    };
    found.map_or(StateDir::Unset, StateDir::Found)
}

#[cfg(test)]
mod tests {
    use super::{StateDir, state_dir};
    use std::ffi::OsString;
    use std::path::PathBuf;

    #[cfg(windows)]
    const ABSOLUTE: &str = "C:\\s";
    #[cfg(not(windows))]
    const ABSOLUTE: &str = "/s";

    fn from(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<OsString> {
        move |name| {
            pairs
                .iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| OsString::from(v))
        }
    }

    #[test]
    fn the_override_wins_and_empty_values_count_as_unset() {
        let got = state_dir(from(&[("ENVS_STATE_DIR", ABSOLUTE), ("HOME", ABSOLUTE)]));
        assert_eq!(got, StateDir::Found(PathBuf::from(ABSOLUTE)));
        assert_eq!(state_dir(from(&[("ENVS_STATE_DIR", "")])), StateDir::Unset);
    }

    #[test]
    fn a_relative_override_is_reported_not_used() {
        let got = state_dir(from(&[("ENVS_STATE_DIR", "state"), ("HOME", ABSOLUTE)]));
        assert_eq!(got, StateDir::Relative);
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn unix_follows_the_xdg_state_directory() {
        let got = state_dir(from(&[("XDG_STATE_HOME", "/x"), ("HOME", "/h")]));
        assert_eq!(got, StateDir::Found(PathBuf::from("/x/envs")));
        let relative = state_dir(from(&[("XDG_STATE_HOME", "x"), ("HOME", "/h")]));
        assert_eq!(
            relative,
            StateDir::Found(PathBuf::from("/h/.local/state/envs"))
        );
        assert_eq!(state_dir(from(&[("HOME", "h")])), StateDir::Unset);
    }
}
