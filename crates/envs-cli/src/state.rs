//! The user's local state directory, where trust records live (catalog-v5 section 8): never
//! next to a catalog and never in a synced folder.

use std::ffi::OsString;
use std::path::PathBuf;

/// `ENVS_STATE_DIR` when set, else the platform's per-user local state directory.
pub fn state_dir(var: impl Fn(&str) -> Option<OsString>) -> Option<PathBuf> {
    let set = |name: &str| var(name).filter(|v| !v.is_empty()).map(PathBuf::from);
    if let Some(dir) = set("ENVS_STATE_DIR") {
        return Some(dir);
    }
    if cfg!(windows) {
        return set("LOCALAPPDATA").map(|dir| dir.join("envs"));
    }
    if cfg!(target_os = "macos") {
        return set("HOME").map(|home| home.join("Library/Application Support/envs"));
    }
    if let Some(dir) = set("XDG_STATE_HOME").filter(|d| d.is_absolute()) {
        return Some(dir.join("envs"));
    }
    set("HOME").map(|home| home.join(".local/state/envs"))
}

#[cfg(test)]
mod tests {
    use super::state_dir;
    use std::ffi::OsString;
    use std::path::PathBuf;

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
        let got = state_dir(from(&[("ENVS_STATE_DIR", "/s"), ("HOME", "/h")]));
        assert_eq!(got, Some(PathBuf::from("/s")));
        assert_eq!(state_dir(from(&[("ENVS_STATE_DIR", "")])), None);
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn unix_follows_the_xdg_state_directory() {
        let got = state_dir(from(&[("XDG_STATE_HOME", "/x"), ("HOME", "/h")]));
        assert_eq!(got, Some(PathBuf::from("/x/envs")));
        let relative = state_dir(from(&[("XDG_STATE_HOME", "x"), ("HOME", "/h")]));
        assert_eq!(relative, Some(PathBuf::from("/h/.local/state/envs")));
    }
}
