//! Section 6 order rules: the run of `set.rotate` operations an operation requires.

use envs_core::op::{Op, Uuid};

use super::checks::Checked;

/// The run is the longest sequence of consecutive `set.rotate` right after `after`. It must
/// rotate exactly `want` (ascending `set_id`), once each, and nothing else.
pub(super) fn run_is(ops: &[Op], after: usize, want: &[Uuid]) -> Checked<()> {
    let run = ops.iter().skip(after + 1).map_while(|op| match op {
        Op::SetRotate { set_id, .. } => Some(set_id),
        _ => None,
    });
    let mut wanted = want.iter();
    for got in run {
        if wanted.next() != Some(got) {
            return Err("the set.rotate run does not rotate exactly the required sets in order");
        }
    }
    if wanted.next().is_some() {
        return Err("the set.rotate run is missing a required set");
    }
    Ok(())
}
