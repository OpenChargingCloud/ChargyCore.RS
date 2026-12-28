/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! The older way to vouch for the key of a meter: the record carries a
//! signature over the charging station, the EVSE, the meter and its key.

use crate::bytes::sha256;
use crate::crypto::{Curve, PublicKey, Signature};
use crate::error::Result;
use crate::json::{stringify, JsonExt, ObjectBuilder, Value};

/// The outcome for one signature of a meter key. That it is valid does not
/// tell who the signer is: the key comes from the same record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeterKeySignature {
    pub valid: bool,
    /// As the signature claims it.
    pub signer: String,
}

/// The given members in this order. What is missing is not part of the signed
/// text either.
fn pick(source: &Value, keys: &[&str]) -> ObjectBuilder {
    keys.iter().fold(ObjectBuilder::new(), |object, key| object.opt(key, source.get(key).cloned()))
}

/// `None` when there is nothing to check.
pub fn check_meter_key_signature(station: &Value, evse: &Value, meter: &Value,
                                 public_key: &Value, signature: &Value) -> Option<MeterKeySignature> {
    if [station, evse, meter, public_key, signature].iter().any(|part| part.is_null()) {
        return None;
    }
    // The order of the members is part of what was signed.
    let key = pick(public_key, &["algorithm", "format", "value"])
        .set("signature", pick(signature, &["signer", "timestamp", "comment", "algorithm", "format"]).build());
    let firmware = pick(&meter["firmware"], &["version"]);
    let meter = pick(meter, &["@id", "vendor", "model"]).set("firmware", firmware.build())
        .opt("signatureFormat", meter.get("signatureFormat").cloned()).set("publicKey", key.build());
    let evse = pick(evse, &["@id", "description", "sockets"]).set("energyMeter", meter.build());
    let signed = pick(station, &["@id", "description", "geoLocation", "address", "softwareVersion"]).set("EVSE", evse.build()).build();

    let verify = || -> Result<bool> {
        let key = PublicKey::from_hex(Curve::Secp256r1, signature.str_at("publicKey").unwrap_or_default())?.validated()?;
        let value = Signature::from_json(Curve::Secp256r1, &signature["signature"])?;
        Ok(key.verify(&sha256(stringify(&signed).as_bytes()), &value))
    };
    Some(MeterKeySignature { valid: verify().unwrap_or(false), signer: signature.str_at("signer").unwrap_or_default().into() })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::json;

    const SIGNER: &str = "041e18532fd4754c02f3041d9c75ceb33b83ffd81ac7ce4fe882ccb1c98bc5896ea4\
        6c311c4e2ff40dd96a3653e6e45445d32dfe486eced75c7a90c6a18881c0a3";
    const SIGNATURE: &str = "3045022100a1bf94ef130470df2fbc2c0529171f6e8cc630bc4923a22ac6fa07e5c6da700f\
        02201bb945caaf56ebc9dc6b2ac75ef2413df2f69e2713d3ad67637d21f726ae31d4";

    #[test]
    fn signed_meter_key() {
        // More members and another order than in the signed text.
        let station = json!({ "@id": "DE*GEF*S1", "softwareVersion": "1.0", "address": { "city": "Jena" }, "description": { "de": "Säule" },
            "geoLocation": { "lat": 50.0, "lng": 11 }, "other": 1 });
        let evse = json!({ "@id": "DE*GEF*E1", "sockets": [{ "type": "2" }] });
        let meter = json!({ "@id": "0901454D48", "vendor": "EMH", "model": "eHZ", "firmware": { "version": "2.1", "x": 1 },
            "signatureFormat": "f" });
        let key = json!({ "algorithm": "secp192r1", "format": "DER", "value": "04AB" });
        let signature = json!({ "signer": "GraphDefined", "timestamp": "2019-03-20T00:00:00Z", "algorithm": "secp256r1", "format": "DER",
            "publicKey": SIGNER, "signature": SIGNATURE });
        let check = |key: &Value, signature: &Value| check_meter_key_signature(&station, &evse, &meter, key, signature);

        assert_eq!(check(&key, &signature), Some(MeterKeySignature { valid: true, signer: "GraphDefined".into() }));
        let other_key = json!({ "algorithm": "secp192r1", "format": "DER", "value": "04AC" });
        assert_eq!(check(&other_key, &signature), Some(MeterKeySignature { valid: false, signer: "GraphDefined".into() }));
        assert_eq!(check(&key, &json!("x")), Some(MeterKeySignature { valid: false, signer: String::new() }));
        assert_eq!(check(&key, &Value::Null), None);
    }
}
