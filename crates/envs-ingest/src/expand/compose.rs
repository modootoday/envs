//! Compose: compose-go 2.18.0 substitutes each unquoted or double-quoted value as its dotenv
//! parser reads it (dotenv/godotenv.go `expandVariables`). A name is looked up in the
//! environment first, then in the values read so far, which `GetEnvFromFile` shares across
//! files. A failed substitution fails the whole read.

use std::collections::HashMap;

use zeroize::Zeroizing;

use crate::cst::{Entry, QuoteStyle};
use crate::dialect::compose_template::{Failure, Mapping, substitute};
use crate::finding::FindingCode;

use super::{ExpansionError, Lookup, Out, Site};

struct Names<'a> {
    env: &'a dyn Lookup,
    read: &'a HashMap<String, Zeroizing<String>>,
    unset: bool,
}

impl Mapping for Names<'_> {
    fn get(&mut self, name: &str) -> Option<Zeroizing<String>> {
        self.env.get(name).or_else(|| self.read.get(name).cloned())
    }

    fn unset(&mut self) {
        self.unset = true;
    }
}

pub(super) fn run(
    units: &[Vec<&Entry>],
    env: &dyn Lookup,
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
                    unset: false,
                };
                let value = substitute(entry.value(), &mut names).map_err(|f| {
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
