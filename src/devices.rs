/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use std::collections::{BTreeSet, HashSet};

use crate::json::{JsonExt, Value};
use crate::model::algorithm_name;

/// The charging pools, stations, EVSEs and energy meters of a record.
#[derive(Debug, Clone, Default)]
pub struct Devices {
    pools: Vec<Value>,
    stations: Vec<Value>,
    evses: Vec<Value>,
    meters: Vec<Value>,
    conflicts: Vec<String>,
}

/// All public keys of a meter in comparable form. Empty without keys.
fn key_fingerprint(meter: &Value) -> String {
    let mut keys: Vec<String> = meter.items("publicKeys").map(|key| {
        let value: String = key.str_at("value").unwrap_or_default().split_whitespace().collect();
        format!("{}|{}", algorithm_name(key.get("algorithm")).unwrap_or_default(), value.to_lowercase())
    }).collect();
    keys.sort();
    keys.join(";")
}

fn set_id(device: &mut Value, key: &str, owner: Option<&str>) {
    if let (Some(members), Some(owner)) = (device.as_object_mut(), owner) {
        members.insert(key.into(), owner.into());
    }
}

fn each(parent: &mut Value, list: &str, mut f: impl FnMut(&mut Value)) {
    parent.get_mut(list).and_then(Value::as_array_mut).into_iter().flatten().for_each(&mut f);
}

fn owned_id(device: &Value) -> Option<String> {
    device.str_at("@id").map(str::to_string)
}

impl Devices {
    /// Collects the devices and writes the identifier of the owner into each
    /// of them.
    pub(crate) fn index(record: &mut Value) -> Self {
        let mut devices = Self::default();
        each(record, "chargingStationOperators", |operator| {
            each(operator, "chargingPools", |pool| devices.add_pool(pool));
            each(operator, "chargingStations", |station| devices.add_station(station));
            each(operator, "EVSEs", |evse| devices.add_evse(evse, None));
        });
        each(record, "chargingPools", |pool| devices.add_pool(pool));
        each(record, "chargingStations", |station| {
            // Only here a station itself has meters.
            let id = owned_id(station);
            each(station, "energyMeters", |meter| set_id(meter, "chargingStationId", id.as_deref()));
            devices.add_station(station);
            each(station, "energyMeters", |meter| devices.add_meter(meter.clone()));
        });
        devices
    }

    fn add_pool(&mut self, pool: &mut Value) {
        each(pool, "chargingStations", |station| self.add_station(station));
        self.pools.push(pool.clone());
    }

    fn add_station(&mut self, station: &mut Value) {
        let id = owned_id(station);
        each(station, "EVSEs", |evse| self.add_evse(evse, id.as_deref()));
        self.stations.push(station.clone());
    }

    fn add_evse(&mut self, evse: &mut Value, station: Option<&str>) {
        set_id(evse, "chargingStationId", station);
        let id = owned_id(evse);
        each(evse, "energyMeters", |meter| {
            set_id(meter, "EVSEId", id.as_deref());
            set_id(meter, "chargingStationId", station);
            self.add_meter(meter.clone());
        });
        self.evses.push(evse.clone());
    }

    fn add_meter(&mut self, meter: Value) {
        if let Some(id) = meter.str_at("@id") {
            let keys = key_fingerprint(&meter);
            let conflict = !keys.is_empty() && self.meters.iter().filter(|known| known.str_at("@id") == Some(id))
                .map(key_fingerprint).any(|known| !known.is_empty() && known != keys);
            if conflict && !self.conflicts.iter().any(|known| known == id) {
                self.conflicts.push(id.to_string());
            }
        }
        self.meters.push(meter);
    }

    pub(crate) fn include(&mut self, other: Self) {
        for id in other.conflicts {
            if !self.conflicts.contains(&id) {
                self.conflicts.push(id);
            }
        }
        other.meters.into_iter().for_each(|meter| self.add_meter(meter));
        self.pools.extend(other.pools);
        self.stations.extend(other.stations);
        self.evses.extend(other.evses);
    }

    /// Meters for which different public keys were stated. Such a meter has no
    /// usable key, because the record does not tell which one is right.
    pub fn conflicting_meter_ids(&self) -> &[String] {
        &self.conflicts
    }

    pub(crate) fn conflicts(&self) -> HashSet<&str> {
        self.conflicts.iter().map(String::as_str).collect()
    }

    /// The meter with this identifier, if possible one with a public key.
    pub fn meter(&self, id: &str) -> Option<&Value> {
        if self.conflicts.iter().any(|known| known == id) {
            return None;
        }
        let mut candidates = self.meters.iter().filter(|meter| meter.str_at("@id") == Some(id));
        let first = candidates.clone().next();
        candidates.find(|meter| meter.items("publicKeys").len() > 0).or(first)
    }

    pub fn evse(&self, id: &str) -> Option<&Value> {
        self.evses.iter().find(|evse| evse.str_at("@id") == Some(id))
    }

    pub fn charging_station(&self, id: &str) -> Option<&Value> {
        self.stations.iter().find(|station| station.str_at("@id") == Some(id))
    }

    pub fn charging_pool(&self, id: &str) -> Option<&Value> {
        self.pools.iter().find(|pool| pool.str_at("@id") == Some(id))
    }

    pub fn meter_ids(&self) -> BTreeSet<&str> {
        self.meters.iter().filter_map(|meter| meter.str_at("@id")).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::json;

    #[test]
    fn owners_and_conflicts() {
        let key = |value: &str| json!([{ "algorithm": "secp256r1", "value": value }]);
        let mut record = json!({ "chargingStations": [{
            "@id": "S", "EVSEs": [{ "@id": "E", "energyMeters": [{ "@id": "M" }, { "@id": "M", "publicKeys": key("04 AA") }] }],
            "energyMeters": [{ "@id": "M", "publicKeys": key("04aa") }, { "@id": "N", "publicKeys": key("01") }, { "@id": "N", "publicKeys": key("02") }]
        }] });
        let devices = Devices::index(&mut record);
        let meter = devices.meter("M").unwrap();
        assert_eq!((meter["EVSEId"].as_str(), meter["chargingStationId"].as_str()), (Some("E"), Some("S")));
        assert!(meter["publicKeys"].is_array());
        assert_eq!(devices.conflicting_meter_ids(), ["N"]);
        assert!(devices.meter("N").is_none());
        assert_eq!(record["chargingStations"][0]["EVSEs"][0]["chargingStationId"], "S");
    }

    #[test]
    fn devices_of_every_owner() {
        let meter = |id: &str| json!([{ "@id": id, "publicKeys": [{ "value": id }] }]);
        let mut record = json!({
            "chargingStationOperators": [{ "@id": "O",
                "chargingPools": [{ "@id": "P1", "chargingStations": [{ "@id": "S1", "EVSEs": [{ "@id": "E1", "energyMeters": meter("M1") }] }] }],
                "chargingStations": [{ "@id": "S2", "EVSEs": [{ "@id": "E2", "energyMeters": meter("M2") }] }],
                "EVSEs": [{ "@id": "E3", "energyMeters": meter("M3") }],
            }],
            "chargingPools": [{ "@id": "P2", "chargingStations": [{ "@id": "S4", "EVSEs": [{ "@id": "E4", "energyMeters": meter("M4") }] }] }],
            "chargingStations": [{ "@id": "S5", "EVSEs": [{ "@id": "E5" }], "energyMeters": meter("M5") }],
        });
        let devices = Devices::index(&mut record);
        assert_eq!(devices.meter_ids().into_iter().collect::<Vec<_>>(), ["M1", "M2", "M3", "M4", "M5"]);
        for (meter, evse, station) in [
            ("M1", Some("E1"), Some("S1")), ("M2", Some("E2"), Some("S2")), ("M3", Some("E3"), None), ("M4", Some("E4"), Some("S4")),
            ("M5", None, Some("S5")),
        ] {
            let found = devices.meter(meter).unwrap();
            assert_eq!((found.str_at("EVSEId"), found.str_at("chargingStationId")), (evse, station), "{meter}");
        }
        assert!(["P1", "P2"].iter().all(|id| devices.charging_pool(id).is_some()));
        assert!(["S1", "S2", "S4", "S5"].iter().all(|id| devices.charging_station(id).is_some()));
        assert!(["E1", "E2", "E3", "E4", "E5"].iter().all(|id| devices.evse(id).is_some_and(|evse| evse.str_at("@id") == Some(id))));
        assert!(devices.evse("S1").is_none() && devices.charging_station("E1").is_none() && devices.charging_pool("O").is_none());
    }
}
