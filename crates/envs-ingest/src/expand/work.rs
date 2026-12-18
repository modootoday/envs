//! A work budget linear in the input. The dotenv-expand references rescan a value after each
//! replacement and can grow it without end; past the budget envs refuses the value.

use std::collections::HashSet;

use crate::finding::FindingCode;

use super::{ExpansionError, Site};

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

    /// A variable read from the environment is input too, counted once per name.
    pub(super) fn grant(&mut self, name: &str, bytes: usize) {
        if !self.granted.insert(name.to_owned()) {
            return;
        }
        self.left = self
            .left
            .saturating_add(FACTOR.saturating_mul(bytes as u64));
    }

    pub(super) fn spend(&mut self, bytes: usize, at: Site) -> Result<(), ExpansionError> {
        let cost = (bytes as u64).saturating_add(1);
        if cost > self.left {
            return Err(at.refuse(FindingCode::ExpansionLimit));
        }
        self.left -= cost;
        Ok(())
    }
}
