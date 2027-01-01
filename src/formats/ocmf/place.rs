/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Where a session took place: what the signed payload says, completed by what
//! the container knows about the same station, EVSE or connector.

use crate::json::{number_to_string, JsonExt, Object, ObjectBuilder, Value};

#[derive(Default)]
pub(super) struct Place {
    pub stations: Option<Value>,
    pub station: Option<Value>,
    pub station_id: Option<Value>,
    pub evse: Option<Value>,
    pub evse_id: Option<Value>,
    pub connector: Option<Value>,
    pub connector_id: Option<Value>,
}

fn first<'a>(object: Option<&'a Value>, list: &str) -> Option<&'a Value> {
    object?.items(list).next()
}

fn members(object: Option<&Value>) -> Object {
    object.and_then(Value::as_object).cloned().unwrap_or_default()
}

/// The object with another value for one member. Without a value the member of
/// the object stays.
fn with(object: Option<&Value>, key: &str, value: Option<&Value>) -> Value {
    let mut object = members(object);
    if let Some(value) = value {
        object.insert(key.into(), value.clone());
    }
    Value::Object(object)
}

/// The cable that a loss compensation was calculated for.
fn cable(loss: &Value) -> Option<Object> {
    let resistance = loss.get("LR").filter(|resistance| resistance.is_number())?;
    let unit = loss.str_at("LU").filter(|unit| !unit.is_empty())?;
    let cable = ObjectBuilder::new()
        .opt("lossCompensation", loss.str_at("LN"))
        .opt("lossCompensationId", loss.num_at("LI").map(number_to_string))
        .set("resistance", resistance.clone())
        .set("resistanceUnit", unit)
        .build();
    Some(members(Some(&cable)))
}

impl Place {
    /// `kind` and `id` are the fields `CT` and `CI`.
    pub fn new(payload: &Value, kind: Option<&str>, id: Option<&str>, container: &Value) -> Self {
        let mut place = Self::default();
        let id = id.map(crate::import::trim).filter(|id| !id.is_empty());
        match (kind.map(str::to_uppercase).as_deref(), id) {
            (Some("EVSEID"), Some(id)) => place.evse_id = Some(id.into()),
            // The identification of a charge box and of its connector.
            (Some("CBIDC"), Some(id)) => {
                if let [station, connector] = id.split_whitespace().collect::<Vec<_>>()[..] {
                    (place.station_id, place.connector_id) = (Some(station.into()), Some(connector.into()));
                }
            }
            _ => {}
        }
        let known_station = first(Some(container), "chargingStations");
        let known_evse = first(known_station, "EVSEs").or_else(|| first(Some(container), "EVSEs"));
        let known_connector = first(known_evse, "connectors").or_else(|| first(Some(container), "connectors"));
        place.add_station(payload, known_station, container);
        if let Some(evse) = known_evse {
            place.add_evse(payload, evse);
        }
        place.add_connector(payload, known_connector);
        place
    }

    fn add_station(&mut self, payload: &Value, known: Option<&Value>, container: &Value) {
        self.station_id = self.station_id.take().or_else(|| known?.get("@id").cloned());
        let Some(id) = &self.station_id else {
            self.stations = container.get("chargingStations").cloned();
            return;
        };
        let known = known.filter(|station| station.get("@id") == Some(id));
        let mut station = with(known, "@id", Some(id));
        if let Some(version) = payload.get("CF") {
            station["firmware"] = with(known.and_then(|station| station.get("firmware")), "version", Some(version));
        }
        let others = container.items("chargingStations").filter(|station| station.get("@id") != Some(id)).cloned();
        self.stations = Some(std::iter::once(station.clone()).chain(others).collect());
        self.station = Some(station);
    }

    fn add_evse(&mut self, payload: &Value, known: &Value) {
        self.evse_id = self.evse_id.take().or_else(|| known.get("@id").cloned());
        if self.evse_id.as_ref() != known.get("@id") {
            return;
        }
        let known_meter = first(Some(known), "energyMeters");
        let mut evse = known.clone();
        if known_meter.is_some() || payload.get("MS").is_some() {
            let signed = |field: &str| payload.get(field).filter(|value| !value.is_null());
            let id = signed("MS").or_else(|| known_meter?.get("@id")).cloned().unwrap_or_else(|| "".into());
            let mut meter = with(known_meter, "@id", Some(&id));
            // OCMF has no field for example for the address of the
            // manufacturer. Such things stay as the container states them.
            for (part, member, field) in [("manufacturer", "name", "MV"), ("model", "name", "MM"), ("firmware", "version", "MF")] {
                meter[part] = with(known_meter.and_then(|meter| meter.get(part)), member, signed(field));
            }
            evse["energyMeters"] = Value::Array(vec![meter]);
        }
        self.evse = Some(evse);
    }

    fn add_connector(&mut self, payload: &Value, known: Option<&Value>) {
        self.connector_id = self.connector_id.take().or_else(|| known?.get("@id").cloned());
        let cable = payload.get("LC").and_then(cable);
        if self.connector_id.is_none() && cable.is_none() {
            return;
        }
        let known = known.filter(|connector| connector.get("@id") == self.connector_id.as_ref());
        let mut connector = with(known, "@id", self.connector_id.as_ref());
        if let Some(signed) = cable {
            let mut cable = members(known.and_then(|connector| connector.get("cable")));
            cable.extend(signed);
            connector["cable"] = cable.into();
        }
        self.connector = Some(connector);
    }
}
