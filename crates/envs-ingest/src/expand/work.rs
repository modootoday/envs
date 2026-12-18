//! A work budget linear in the input, shared by every unit of one expansion. References can
//! grow a value without end, by rescanning it or by chaining keys; past the budget envs
//! refuses the value. Only the caller's environment adds to the input, once per name.

use std::collections::HashSet;

use zeroize::Zeroizing;

use crate::finding::FindingCode;

use super::{ExpansionError, Lookup, Site};

/// Bytes of work allowed for each byte of input, and the floor for short inputs.
const FACTOR: u64 = 64;
const FLOOR: u64 = 1 << 20;

pub(super) struct Work {
    left: u64,
    granted: HashSet<String>,
}

impl Work {
    pub(super) fn new(input: usize) -> Self {
        Self {
            left: FLOOR.saturating_add(FACTOR.saturating_mul(input as u64)),
            granted: HashSet::new(),
        }
    }

    /// Reads the caller's environment. Its values are input too, counted once per name; values
    /// a stage produced itself, such as earlier units' output, are never counted.
    pub(super) fn caller(&mut self, env: &dyn Lookup, name: &str) -> Option<Zeroizing<String>> {
        let value = env.get(name)?;
        if self.granted.insert(name.to_owned()) {
            self.left = self
                .left
                .saturating_add(FACTOR.saturating_mul(value.len() as u64));
        }
        Some(value)
    }

    /// Takes work for that many bytes; false once the budget is spent.
    pub(super) fn take(&mut self, bytes: usize) -> bool {
        let cost = (bytes as u64).saturating_add(1);
        if cost > self.left {
            self.left = 0;
            return false;
        }
        self.left -= cost;
        true
    }

    pub(super) fn spend(&mut self, bytes: usize, at: Site) -> Result<(), ExpansionError> {
        if self.take(bytes) {
            Ok(())
        } else {
            Err(at.refuse(FindingCode::ExpansionLimit))
        }
    }
}
