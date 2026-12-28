/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Since when, and until when, algorithms and keys can be relied on. The reader
//! of an archive maintains these rules, the archive never brings its own.

use std::collections::HashMap;

use crate::error::{bail, Result};
use crate::json::{json, Value};
use crate::model::text_enum;

use super::fields::{count, exact, instant, is_blank, is_lower_hex, optional};

text_enum! {
    /// Whether an algorithm was secure at some time.
    AlgorithmStatus { Acceptable = "acceptable", Deprecated = "deprecated", Forbidden = "forbidden", Unknown = "unknown" }
}
text_enum! {
    /// Whether a key was valid at some time. `Stale` means that nobody has
    /// checked for a revocation since.
    KeyStatus { Valid = "valid", NotYetValid = "notYetValid", Expired = "expired", Revoked = "revoked", Unknown = "unknown",
                Stale = "stale" }
}
text_enum! {
    /// Whether an archive was protected without a gap. Says nothing about the
    /// correctness of a measurement.
    Preservation { Unproven = "unproven", Preserved = "preserved", RenewalRequired = "renewalRequired", Broken = "broken" }
}

impl Preservation {
    pub fn is_supported(self) -> bool {
        matches!(self, Self::Preserved | Self::RenewalRequired)
    }

    /// Of one time stamp, from everything it relied on over its lifetime.
    pub(crate) fn of(algorithms: &[AlgorithmStatus], keys: &[KeyStatus]) -> Self {
        let bad_key = |key: &KeyStatus| matches!(key, KeyStatus::Revoked | KeyStatus::Expired | KeyStatus::NotYetValid);
        if algorithms.contains(&AlgorithmStatus::Forbidden) || keys.iter().any(bad_key) {
            Self::Broken
        } else if algorithms.contains(&AlgorithmStatus::Unknown) || keys.iter().any(|key| *key != KeyStatus::Valid) {
            Self::Unproven
        } else if algorithms.contains(&AlgorithmStatus::Deprecated) {
            Self::RenewalRequired
        } else {
            Self::Preserved
        }
    }

    /// Of consecutive time stamps. A successor in time settles an earlier warning.
    pub(crate) fn of_all(stamps: &[Self]) -> Self {
        [Self::Broken, Self::Unproven].into_iter().find(|status| stamps.contains(status))
            .or_else(|| stamps.last().copied()).unwrap_or(Self::Unproven)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CryptoAssessment {
    /// Unix milliseconds.
    pub at: i64,
    pub algorithm: AlgorithmStatus,
    pub key: KeyStatus,
}

impl CryptoAssessment {
    /// Whether a signature made at that time is worthless.
    pub(crate) fn is_invalid(&self) -> bool {
        self.algorithm == AlgorithmStatus::Forbidden || matches!(self.key, KeyStatus::Revoked | KeyStatus::NotYetValid | KeyStatus::Expired)
    }

    pub(crate) fn is_flawless(&self) -> bool {
        self.algorithm == AlgorithmStatus::Acceptable && self.key == KeyStatus::Valid
    }

    pub fn to_json(&self) -> Value {
        json!({ "at": self.at, "algorithm": self.algorithm.as_str(), "key": self.key.as_str() })
    }
}

#[derive(Debug, Clone)]
struct Algorithm {
    valid_from: i64,
    deprecated_from: Option<i64>,
    forbidden_from: Option<i64>,
}

#[derive(Debug, Clone)]
struct Key {
    valid_from: i64,
    valid_until: i64,
    revoked_from: Option<i64>,
    checked_through: i64,
}

/// A checked long-term policy. Algorithms only ever get worse, therefore it is
/// enough to check both ends of a period.
#[derive(Debug, Clone)]
pub struct PolicyTimeline {
    policy: Value,
    algorithms: HashMap<String, Algorithm>,
    keys: HashMap<String, Key>,
}

impl PolicyTimeline {
    /// `{ id, version, algorithms: [{ algorithm, validFrom, deprecatedFrom,
    /// forbiddenFrom }], keys: [{ keyId, validFrom, validUntil, revokedFrom,
    /// checkedThrough }] }`, all times in Unix milliseconds.
    pub fn new(policy: &Value) -> Result<Self> {
        let root = exact(Some(policy), &["id", "version", "algorithms", "keys"], "long-term policy")?;
        let (Some(algorithm_rules), Some(key_rules)) = (root["algorithms"].as_array(), root["keys"].as_array()) else {
            bail!("Invalid long-term policy");
        };
        if root["id"].as_str().is_none_or(is_blank) || count(root.get("version")).is_none_or(|version| version == 0) {
            bail!("Invalid long-term policy identifier or version");
        }
        let time = |value: Option<&Value>| match instant(value) {
            Some(time) => Ok(time),
            None => bail!("Invalid time in long-term policy"),
        };
        let (mut algorithms, mut keys) = (HashMap::new(), HashMap::new());
        for rule in algorithm_rules {
            let rule = exact(Some(rule), &["algorithm", "validFrom", "deprecatedFrom", "forbiddenFrom"], "algorithm timeline")?;
            let name = rule["algorithm"].as_str().unwrap_or_default();
            let algorithm = Algorithm {
                valid_from: time(rule.get("validFrom"))?,
                deprecated_from: optional(rule.get("deprecatedFrom"), time)?,
                forbidden_from: optional(rule.get("forbiddenFrom"), time)?,
            };
            let deprecated = algorithm.deprecated_from.unwrap_or(algorithm.valid_from);
            if is_blank(name) || deprecated < algorithm.valid_from
                || algorithm.forbidden_from.is_some_and(|forbidden| forbidden < deprecated)
                || algorithms.insert(name.to_string(), algorithm).is_some()
            {
                bail!("Invalid or duplicate algorithm timeline");
            }
        }
        for rule in key_rules {
            let rule = exact(Some(rule), &["keyId", "validFrom", "validUntil", "revokedFrom", "checkedThrough"], "key history")?;
            let id = rule["keyId"].as_str().unwrap_or_default();
            let key = Key {
                valid_from: time(rule.get("validFrom"))?,
                valid_until: time(rule.get("validUntil"))?,
                revoked_from: optional(rule.get("revokedFrom"), time)?,
                checked_through: time(rule.get("checkedThrough"))?,
            };
            if !is_lower_hex(id, 64) || key.valid_from >= key.valid_until || keys.insert(id.to_string(), key).is_some() {
                bail!("Invalid or duplicate key history");
            }
        }
        Ok(Self { policy: policy.clone(), algorithms, keys })
    }

    pub fn as_json(&self) -> &Value {
        &self.policy
    }

    pub fn algorithm_at(&self, name: &str, at: i64) -> AlgorithmStatus {
        match self.algorithms.get(name) {
            None => AlgorithmStatus::Unknown,
            Some(rule) if at < rule.valid_from || rule.forbidden_from.is_some_and(|from| at >= from) => AlgorithmStatus::Forbidden,
            Some(rule) if rule.deprecated_from.is_some_and(|from| at >= from) => AlgorithmStatus::Deprecated,
            Some(_) => AlgorithmStatus::Acceptable,
        }
    }

    /// `revoked_from` is a revocation the evidence itself contains.
    pub fn assess(&self, algorithm: &str, key_id: Option<&str>, at: i64, revoked_from: Option<i64>) -> CryptoAssessment {
        let since = |time: Option<i64>| time.is_some_and(|time| at >= time);
        let key = match key_id.and_then(|id| self.keys.get(id)) {
            _ if since(revoked_from) => KeyStatus::Revoked,
            None => KeyStatus::Unknown,
            Some(key) if since(key.revoked_from) => KeyStatus::Revoked,
            Some(key) if at < key.valid_from => KeyStatus::NotYetValid,
            Some(key) if at >= key.valid_until => KeyStatus::Expired,
            Some(key) if at > key.checked_through => KeyStatus::Stale,
            Some(_) => KeyStatus::Valid,
        };
        CryptoAssessment { at, algorithm: self.algorithm_at(algorithm, at), key }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> Value {
        json!({ "id": "policy", "version": 1,
                "algorithms": [{ "algorithm": "ES384", "validFrom": 10, "deprecatedFrom": 20, "forbiddenFrom": 30 }],
                "keys": [{ "keyId": "0".repeat(64), "validFrom": 10, "validUntil": 40, "revokedFrom": 35, "checkedThrough": 25 }] })
    }

    #[test]
    fn status_changes_at_the_exact_instant() {
        let timeline = PolicyTimeline::new(&policy()).unwrap();
        let at = |at| {
            let assessment = timeline.assess("ES384", Some(&"0".repeat(64)), at, None);
            (assessment.algorithm, assessment.key)
        };
        use {AlgorithmStatus as A, KeyStatus as K};
        for (time, expected) in [(9, (A::Forbidden, K::NotYetValid)), (10, (A::Acceptable, K::Valid)), (20, (A::Deprecated, K::Valid)),
                                 (25, (A::Deprecated, K::Valid)), (26, (A::Deprecated, K::Stale)), (30, (A::Forbidden, K::Stale)),
                                 (35, (A::Forbidden, K::Revoked)), (40, (A::Forbidden, K::Revoked))] {
            assert_eq!(at(time), expected, "{time}");
        }
        assert_eq!(timeline.assess("ES256", None, 15, None).to_json(), json!({ "at": 15, "algorithm": "unknown", "key": "unknown" }));
        assert_eq!(timeline.assess("ES384", None, 15, Some(15)).key, K::Revoked);
    }

    #[test]
    fn invalid_policies_are_rejected() {
        for (pointer, value) in [
            ("/id", json!(" ")), ("/version", json!(0)), ("/algorithms/0/validFrom", json!(21)), ("/algorithms/0/forbiddenFrom", json!(19)),
            ("/algorithms/0/algorithm", json!("")), ("/algorithms/0/deprecatedFrom", json!(-1)), ("/keys/0/validUntil", json!(10)),
            ("/keys/0/keyId", json!("A".repeat(64))), ("/keys/0", json!({})), ("/keys", json!(null)),
        ] {
            let mut policy = policy();
            *policy.pointer_mut(pointer).unwrap() = value;
            assert!(PolicyTimeline::new(&policy).is_err(), "{pointer}");
        }
        let mut twice = policy();
        let rule = twice["algorithms"][0].clone();
        twice["algorithms"].as_array_mut().unwrap().push(rule);
        assert!(PolicyTimeline::new(&twice).is_err());
    }
}
