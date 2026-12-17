//! Steps 4 and 5 of section 12: sources mapped to set names, and the version 4 releases and
//! pointer, which are unauthenticated, shown to the user to confirm or change.

use std::collections::{BTreeSet, HashMap, HashSet};

use envs_core::rules::valid_set_name;

use super::ImportError;
use super::source::{ReleaseRow, SourceRow};

const MAX_SET_NAME: usize = 63;

/// The default set name of a source alias (section 12 step 4), before collisions.
#[must_use]
pub fn default_set_name(alias: &str) -> String {
    let mapped: String = alias
        .chars()
        .map(|c| {
            let c = c.to_ascii_lowercase();
            if c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = mapped.trim_start_matches(|c: char| !c.is_ascii_alphanumeric());
    let mut name = if trimmed.is_empty() {
        "source".to_owned()
    } else {
        trimmed.to_owned()
    };
    name.truncate(MAX_SET_NAME);
    name
}

/// `base` with the smallest suffix `-2`, `-3`, ... not in `taken`, cut to fit 63 characters.
/// `next` remembers, per cut stem, the first suffix not yet known to be taken, so each taken
/// name is stepped over once and many collisions stay linear.
fn with_suffix(base: &str, taken: &HashSet<String>, next: &mut HashMap<String, u64>) -> String {
    let mut n = 2u64;
    loop {
        let digits = n.to_string().len();
        // Default names are ASCII, so any cut is a character boundary.
        let keep = MAX_SET_NAME.saturating_sub(digits + 1).min(base.len());
        let stem = &base[..keep];
        let from = next.get(stem).copied().unwrap_or(2).max(n);
        if from.to_string().len() != digits {
            n = from;
            continue;
        }
        n = from;
        let candidate = format!("{stem}-{n}");
        next.insert(stem.to_owned(), n + 1);
        if !taken.contains(&candidate) {
            return candidate;
        }
        n += 1;
    }
}

/// One version 4 source and the set it becomes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetMapping {
    /// From the version 4 file: untrusted text, escape it before display.
    pub source_id: String,
    pub alias: String,
    /// The set name to write; the user may change it.
    pub set_name: String,
    /// Keys of this source at the pointer release.
    pub keys_at_pointer: usize,
    /// Items of this source over every release.
    pub items: usize,
}

/// One version 4 release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    /// From the version 4 file: untrusted text, escape it before display.
    pub revision_id: String,
    pub created_at: String,
    pub items: usize,
}

/// What the import will write, shown before anything is written. Version 4 order, times
/// and pointer are unauthenticated, so the user confirms them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub file_sha256: [u8; 32],
    pub schema_version: u32,
    pub sets: Vec<SetMapping>,
    /// `(alias, set name)` of each source whose default name collided and got a suffix.
    pub collisions: Vec<(String, String)>,
    /// Oldest first; version numbers follow this order. Proposed by `created_at`.
    pub releases: Vec<Release>,
    /// The `revision_id` imported as `enabled` and named by `current`.
    pub pointer: Option<String>,
    pub skipped: Vec<super::Skipped>,
}

/// The user's review of a plan: it may rename sets, reorder releases or move the pointer,
/// and returns false to refuse the import.
pub trait Confirm {
    fn confirm(&mut self, plan: &mut Plan) -> bool;
}

impl<F: FnMut(&mut Plan) -> bool> Confirm for F {
    fn confirm(&mut self, plan: &mut Plan) -> bool {
        self(plan)
    }
}

/// Default set names in alias order, with collisions resolved and listed.
pub(crate) fn set_names(sources: &[SourceRow]) -> (Vec<String>, Vec<(String, String)>) {
    let mut order: Vec<usize> = (0..sources.len()).collect();
    order.sort_by(|&a, &b| {
        (&sources[a].alias, &sources[a].source_id).cmp(&(&sources[b].alias, &sources[b].source_id))
    });
    let mut names = vec![String::new(); sources.len()];
    let mut taken = HashSet::new();
    let mut next = HashMap::new();
    let mut collisions = Vec::new();
    for i in order {
        let base = default_set_name(&sources[i].alias);
        let name = if taken.contains(&base) {
            let name = with_suffix(&base, &taken, &mut next);
            collisions.push((sources[i].alias.clone(), name.clone()));
            name
        } else {
            base
        };
        taken.insert(name.clone());
        names[i] = name;
    }
    (names, collisions)
}

/// Releases in the proposed order: `created_at`, then `revision_id`.
pub(crate) fn proposed_order(releases: &[ReleaseRow]) -> Vec<usize> {
    let mut order: Vec<usize> = (0..releases.len()).collect();
    order.sort_by(|&a, &b| {
        (&releases[a].created_at, &releases[a].revision_id)
            .cmp(&(&releases[b].created_at, &releases[b].revision_id))
    });
    order
}

/// The confirmed choices, as indexes into the rows read from the file.
#[derive(Debug)]
pub(crate) struct Confirmed {
    pub set_names: Vec<String>,
    /// Release row index to its 1-based position in the confirmed order.
    pub position: Vec<u64>,
    pub pointer: Option<usize>,
}

/// Checks what the user returned: the same sources, valid and distinct set names, the same
/// releases in some order, and a pointer that is one of them.
pub(crate) fn check(
    plan: &Plan,
    sources: &[SourceRow],
    releases: &[ReleaseRow],
) -> Result<Confirmed, ImportError> {
    let same_sources = plan.sets.len() == sources.len()
        && plan
            .sets
            .iter()
            .zip(sources)
            .all(|(m, s)| m.source_id == s.source_id);
    if !same_sources {
        return Err(ImportError::Plan("the sources of the plan were changed"));
    }
    let mut seen = BTreeSet::new();
    for m in &plan.sets {
        if !valid_set_name(&m.set_name) || !seen.insert(m.set_name.as_str()) {
            return Err(ImportError::Plan("a set name is invalid or used twice"));
        }
    }
    if plan.releases.len() != releases.len() {
        return Err(ImportError::Plan("the releases of the plan were changed"));
    }
    let index_of: HashMap<&str, usize> = releases
        .iter()
        .enumerate()
        .map(|(i, r)| (r.revision_id.as_str(), i))
        .collect();
    let mut position = vec![0u64; releases.len()];
    for (at, r) in plan.releases.iter().enumerate() {
        let index = *index_of
            .get(r.revision_id.as_str())
            .ok_or(ImportError::Plan("the releases of the plan were changed"))?;
        if position[index] != 0 {
            return Err(ImportError::Plan("a release is listed twice"));
        }
        position[index] = u64::try_from(at).unwrap_or(u64::MAX - 1) + 1;
    }
    let pointer = match &plan.pointer {
        None => None,
        Some(id) => Some(
            *index_of
                .get(id.as_str())
                .ok_or(ImportError::Plan("the pointer names no release"))?,
        ),
    };
    Ok(Confirmed {
        set_names: plan.sets.iter().map(|m| m.set_name.clone()).collect(),
        position,
        pointer,
    })
}
