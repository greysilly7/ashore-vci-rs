// SPDX-FileCopyrightText: 2026 TopScan project contributors
// SPDX-License-Identifier: AGPL-3.0-only
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    pub schema_version: u32,
    pub name: String,
    pub parent: Option<String>,
    pub protocol: Option<u32>,
    pub bitrate: Option<u32>,
    pub pins: Option<u32>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileError {
    Missing(String),
    Cycle(String),
    Conflict(String),
    InvalidSchema,
}
#[derive(Default)]
pub struct ProfileRegistry {
    profiles: HashMap<String, Profile>,
}
impl ProfileRegistry {
    pub fn insert(&mut self, profile: Profile) -> Result<(), ProfileError> {
        if profile.schema_version == 0 || profile.name.is_empty() {
            return Err(ProfileError::InvalidSchema);
        }
        self.profiles.insert(profile.name.clone(), profile);
        Ok(())
    }
    pub fn resolve(&self, name: &str) -> Result<Profile, ProfileError> {
        let mut seen = HashSet::new();
        self.resolve_inner(name, &mut seen)
    }
    fn resolve_inner(
        &self,
        name: &str,
        seen: &mut HashSet<String>,
    ) -> Result<Profile, ProfileError> {
        if !seen.insert(name.to_string()) {
            return Err(ProfileError::Cycle(name.into()));
        }
        let p = self
            .profiles
            .get(name)
            .ok_or_else(|| ProfileError::Missing(name.into()))?
            .clone();
        let Some(parent) = p.parent.clone() else {
            return Ok(p);
        };
        let base = self.resolve_inner(&parent, seen)?;
        Ok(Profile {
            schema_version: p.schema_version,
            name: p.name,
            parent: p.parent,
            protocol: p.protocol.or(base.protocol),
            bitrate: p.bitrate.or(base.bitrate),
            pins: p.pins.or(base.pins),
        })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn inheritance_and_cycle() {
        let mut r = ProfileRegistry::default();
        r.insert(Profile {
            schema_version: 1,
            name: "base".into(),
            parent: None,
            protocol: Some(6),
            bitrate: Some(500000),
            pins: None,
        })
        .unwrap();
        r.insert(Profile {
            schema_version: 1,
            name: "car".into(),
            parent: Some("base".into()),
            protocol: None,
            bitrate: None,
            pins: Some(0x060e),
        })
        .unwrap();
        assert_eq!(r.resolve("car").unwrap().protocol, Some(6));
    }
}
