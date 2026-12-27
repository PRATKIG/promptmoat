//! Two layers of defence against prompt injection.
//!
//! The [`scan`] function points out suspicious text. It can be fooled, so it is only a warning light.
//! The [`Gate`] does not try to understand the text. It tracks which tools an agent has used and blocks the
//! combinations that would let a successful injection do damage.

mod gate;
mod scan;

pub use gate::{Decision, Gate, Policy, PolicyError};
pub use scan::{scan, wrap, Sign};
