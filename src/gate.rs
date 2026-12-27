//! Block dangerous combinations of tools, whatever the text says.

use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// What a tool can do. An injection needs all three at once to steal data: hostile text gets in, private data
/// is read, and something goes out.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Ability {
    /// Returns text that a stranger may have written.
    ReadsUntrusted,
    /// Returns data that must not leave.
    ReadsPrivate,
    /// Sends something out, or changes something that cannot be undone.
    Acts,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    tools: BTreeMap<String, BTreeSet<Ability>>,
    /// Places a tool may send to even after untrusted text was read, such as the user's own address.
    #[serde(default)]
    trusted_targets: BTreeMap<String, BTreeSet<String>>,
}

#[derive(Debug)]
pub struct PolicyError(String);

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the policy is not valid: {}", self.0)
    }
}

impl std::error::Error for PolicyError {}

impl Policy {
    pub fn parse(json: &str) -> Result<Self, PolicyError> {
        let policy: Self = serde_json::from_str(json).map_err(|e| PolicyError(e.to_string()))?;
        match policy.trusted_targets.keys().find(|name| !policy.tools.contains_key(*name)) {
            Some(name) => Err(PolicyError(format!("trusted_targets names the unknown tool {name}"))),
            None => Ok(policy),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    Allow,
    /// A person has to confirm this call.
    Ask(String),
    Deny(String),
}

/// Follows one conversation. Once untrusted text is in the context, it stays there.
pub struct Gate {
    policy: Policy,
    untrusted: Option<String>,
    private: Option<String>,
}

impl Gate {
    pub fn new(policy: Policy) -> Self {
        Self { policy, untrusted: None, private: None }
    }

    /// Decide about a call before it runs. ``target`` is where it sends something, if anywhere.
    pub fn check(&mut self, tool: &str, target: Option<&str>) -> Decision {
        let Some(abilities) = self.policy.tools.get(tool) else {
            return Decision::Deny(format!("{tool} is not in the policy"));
        };
        if abilities.contains(&Ability::Acts) {
            let known = self.policy.trusted_targets.get(tool);
            let trusted = target.is_some_and(|t| known.is_some_and(|list| list.contains(t)));
            // A tool can bring in untrusted text or private data and act on it within a single call.
            let own = |ability| abilities.contains(&ability).then(|| tool.to_owned());
            let untrusted = self.untrusted.clone().or_else(|| own(Ability::ReadsUntrusted));
            let private = self.private.clone().or_else(|| own(Ability::ReadsPrivate));
            match (untrusted, private) {
                (Some(u), Some(p)) if !trusted => {
                    return Decision::Deny(format!(
                        "{tool} could send out private data from {p}, on the word of untrusted text from {u}"
                    ));
                }
                (Some(u), None) if !trusted => {
                    return Decision::Ask(format!("untrusted text from {u} may be behind this call"));
                }
                _ => {}
            }
        }
        if abilities.contains(&Ability::ReadsUntrusted) {
            self.untrusted.get_or_insert_with(|| tool.to_owned());
        }
        if abilities.contains(&Ability::ReadsPrivate) {
            self.private.get_or_insert_with(|| tool.to_owned());
        }
        Decision::Allow
    }
}
