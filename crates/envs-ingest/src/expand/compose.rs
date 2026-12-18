//! Compose: compose-go 2.18.0 substitutes each unquoted or double-quoted value as its dotenv
//! parser reads it (dotenv/godotenv.go `expandVariables`). A name is looked up in the
//! environment first, then in the values read so far, which `GetEnvFromFile` shares across
//! files. A failed substitution fails the whole read.

use std::collections::HashMap;

use zeroize::Zeroizing;

use crate::cst::{Entry, QuoteStyle};
use crate::dialect::compose_template::{Failure, Mapping, substitute};
use crate::finding::FindingCode;

use super::work::Work;
use super::{ExpansionError, Lookup, Out, Site};

struct Names<'a> {
    env: &'a dyn Lookup,
    read: &'a HashMap<String, Zeroizing<String>>,
    work: &'a mut Work,
    unset: bool,
    spent: bool,
}

impl Mapping for Names<'_> {
    /// Every value handed out is copied into the result, so its length is charged as work.
    fn get(&mut self, name: &str) -> Option<Zeroizing<String>> {
        let value = self
            .work
            .caller(self.env, name)
            .or_else(|| self.read.get(name).cloned());
        let cost = match &value {
            Some(v) => v.len(),
            None => 0,
        };
        if self.spent || !self.work.take(cost) {
            self.spent = true;
            return Some(Zeroizing::new(String::new()));
        }
        value
    }

    fn unset(&mut self) {
        self.unset = true;
    }
}

pub(super) fn run(
    units: &[Vec<&Entry>],
    env: &dyn Lookup,
    work: &mut Work,
    out: &mut Out,
) -> Result<(), ExpansionError> {
    let mut read: HashMap<String, Zeroizing<String>> = HashMap::new();
    for (u, unit) in units.iter().enumerate() {
        for (i, entry) in unit.iter().enumerate() {
            let at = Site::of(u, i, entry);
            let value = if entry.quote() == QuoteStyle::Single {
                entry.value().clone()
            } else {
                let mut names = Names {
                    env,
                    read: &read,
                    work: &mut *work,
                    unset: false,
                    spent: false,
                };
                let value = substitute(entry.value(), &mut names);
                if names.spent {
                    return Err(at.refuse(FindingCode::ExpansionLimit));
                }
                let value = value.map_err(|f| {
                    at.refuse(match f {
                        Failure::Invalid => FindingCode::InvalidTemplate,
                        Failure::Required => FindingCode::RequiredVariable,
                        Failure::Deep => FindingCode::Unconfirmed,
                    })
                })?;
                if names.unset {
                    out.find(at, FindingCode::UnsetVariable);
                }
                value
            };
            read.insert(entry.key().to_owned(), value.clone());
            out.set(u, i, value);
        }
    }
    Ok(())
}
