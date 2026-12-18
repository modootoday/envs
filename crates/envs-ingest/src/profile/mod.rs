//! Profiles: which files a tool reads, in which directory and order, with which dialect and
//! expansion, and who wins. A profile is data; the resolver turns it into a plan over the
//! caller's tree, and the merge applies the plan to the parsed files.

mod builtin;
mod detect;
mod merge;
mod model;
mod path;
mod plan;
mod scopes;
mod tree;

pub use builtin::BUILTIN;
pub use detect::{Detection, detect};
pub use merge::{Merged, MergedTarget, Origin, Provenance, Value};
pub use model::{
    Accept, Cond, Exposure, Fallback, FileRule, ItemForm, ListParam, Merge, Missing, Param,
    Profile, Rank, Reference, Refusal, Signal, Source, Stage, Switch, Target, Unit,
};
pub use plan::{LayoutFinding, Plan, PlannedFile, TargetPlan};
pub use tree::{FileRef, Inputs, Kind, OverlayEntry, ReadError, Tree};

impl Profile<'static> {
    /// The built-in profile of this name.
    #[must_use]
    pub fn builtin(name: &str) -> Option<&'static Profile<'static>> {
        BUILTIN.iter().find(|p| p.name == name)
    }
}
