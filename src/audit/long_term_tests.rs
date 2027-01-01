/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Archives of real records over decades: renewals that come too late, clocks
//! that are not independent, and signers nobody has selected.

use vanaheimr_cose::{CoseAlgorithm, CoseCurve, CoseKey, CoseKeyParts};

use super::endorsement::ENDORSEMENT_CONTENT_TYPE;
use super::testing::{key, package, public, timeline, year};
use super::*;
use crate::bytes::from_hex;
use crate::json::{canonical, json, JsonExt};
use crate::testing::{fixture, fixture_text};
use crate::time::parse_date;
use crate::InputFile;

const EV: &str = "ev/full-session-ctr-ev.json";

fn hybrid() -> CoseKey {
    CoseKey::from_akp_seed(CoseAlgorithm::MlDsa44Ed25519, &[7; 64], CoseKeyParts::default()).unwrap()
}

fn post_quantum() -> CoseKey {
    CoseKey::from_akp_seed(CoseAlgorithm::MlDsa65, &[6; 32], CoseKeyParts::default()).unwrap()
}

fn known(key_id: &str) -> Value {
    json!({ "keyId": key_id, "validFrom": 0, "validUntil": year(2060), "revokedFrom": null, "checkedThrough": year(2050) })
}

/// The rules of [`timeline`], with more keys and the algorithms of these tests.
fn policy(keys: &[String]) -> Value {
    let keys = keys.iter().cloned().chain([hybrid(), post_quantum()].map(|key| key_id(&key).unwrap())).map(|id| known(&id)).collect();
    let mut policy = timeline(keys).as_json().clone();
    for algorithm in ["ML-DSA-65", "ML-DSA-44-Ed25519", "ECDSA-secp192r1-SHA256"] {
        let rule = json!({ "algorithm": algorithm, "validFrom": 0, "deprecatedFrom": null, "forbiddenFrom": null });
        policy["algorithms"].as_array_mut().unwrap().push(rule);
    }
    policy
}

/// Changes what is known about one key.
fn with_key(mut policy: Value, key_id: &str, field: &str, value: i64) -> Value {
    let keys = policy["keys"].as_array_mut().unwrap();
    keys.iter_mut().find(|key| key["keyId"] == key_id).unwrap()[field] = json!(value);
    policy
}

fn options(now: i64) -> LongTermOptions {
    LongTermOptions {
        evaluated_at: now, policy: policy(&[]), manifest_key: Some(public(3)),
        time_keys: [key(4), post_quantum(), hybrid()].map(|key| key.public_key().unwrap()).into(), ..LongTermOptions::default()
    }
}

/// Key 6 is another key of the holder of key 4.
fn quorum(now: i64, required: usize) -> LongTermOptions {
    let keys = [(key(4), "A"), (key(5), "B"), (key(6), "A"), (post_quantum(), "D"), (hybrid(), "B")];
    let authorities = keys.iter().map(|(key, holder)| {
        TimeAuthority { key_id: key_id(key).unwrap(), holder: (*holder).into(), rfc3161: None }
    }).collect();
    LongTermOptions {
        time_keys: keys.iter().map(|(key, _)| key.public_key().unwrap()).collect(), history: Some(json!({ "bindings": [] })),
        quorum: Some(TimeQuorum { required, max_uncertainty_ms: 2000, authorities }), ..options(now)
    }
}

fn stamp(archive: &[u8], hash: Digest, at: i64, key: &CoseKey) -> Vec<u8> {
    append_timestamp(archive, &timestamp_request(archive, hash).unwrap().sign(at, key).unwrap()).unwrap()
}

fn round(archive: &[u8], targets: &[TimeTarget], votes: &[(&CoseKey, i64, i64)]) -> Vec<u8> {
    let request = time_round_request(archive, targets, Digest::Sha384).unwrap();
    let tokens = votes.iter().map(|(key, at, uncertainty)| request.sign(*at, *uncertainty, key).unwrap()).collect();
    append_time_round(archive, &request, tokens).unwrap()
}

/// Packed and signed by key 3.
fn packed(file: InputFile, policy: VerificationPolicy) -> Vec<u8> {
    let report = ReportOptions { policy, ..ReportOptions::default() };
    create_package(&[file], &PackageOptions { report, manifest_key: Some(key(3)), ..PackageOptions::default() }).unwrap()
}

fn plain(path: &str) -> Vec<u8> {
    packed(InputFile::new(path, fixture(path)), VerificationPolicy::default())
}

fn verify(archive: &[u8], options: &LongTermOptions) -> Value {
    verify_long_term(archive, options).unwrap().as_json().clone()
}

fn error(archive: &[u8], options: &LongTermOptions) -> String {
    verify_long_term(archive, options).unwrap_err().to_string()
}

fn acknowledge(archive: &[u8], key: &CoseKey) -> Vec<u8> {
    let input = EndorsementInput { role: EndorsementRole::Officer, replay: None, application: None, application_check: None,
                                   authority: None, reference: None, claimed_at: None };
    create_endorsement(archive, &input, key).unwrap()
}

#[test]
fn only_a_timely_renewal_preserves_an_archive() {
    let first = stamp(&package(), Digest::Sha384, year(2027), &key(4));
    let now = options(year(2045));
    assert_eq!(verify(&first, &now)["preservation"], "broken");
    let renewed = stamp(&first, Digest::Sha512, year(2031), &post_quantum());
    let report = verify(&renewed, &now);
    assert_eq!((&report["preservation"], &report["firstProvenAt"]), (&json!("preserved"), &json!(year(2027))));
    assert_eq!((&report["timestamps"][1]["algorithm"], &report["timestamps"][1]["hash"]), (&json!("ML-DSA-65"), &json!("SHA-512")));
    assert_eq!((&report["manifest"]["atProof"]["algorithm"], &report["manifest"]["atEvaluation"]["algorithm"]),
               (&json!("acceptable"), &json!("forbidden")));
    // ES384 is forbidden from 2035, so that the renewal is a year too late.
    let late = verify(&stamp(&first, Digest::Sha384, year(2035), &post_quantum()), &now);
    assert_eq!((&late["preservation"], &late["firstProvenAt"]), (&json!("broken"), &Value::Null));
    assert_eq!(verify(&stamp(&first, Digest::Sha384, year(2035) - 1, &post_quantum()), &now)["preservation"], "preserved");

    // The key of the first clock was not secure any more when the second took over.
    let revoked = |at| verify(&renewed, &LongTermOptions { policy: with_key(policy(&[]), &key_id(&key(4)).unwrap(), "revokedFrom", at), ..now.clone() });
    assert_eq!((&revoked(year(2031))["preservation"], &revoked(year(2031))["firstProvenAt"]), (&json!("broken"), &Value::Null));
    assert_eq!(revoked(year(2031) + 1)["preservation"], "preserved");

    // Without any time stamp, neither the report nor its date prove anything.
    let unproven = verify(&package(), &now);
    assert_eq!((&unproven["preservation"], &unproven["firstProvenAt"], &unproven["manifest"]["atProof"]),
               (&json!("unproven"), &Value::Null, &Value::Null));
    assert_eq!(original_package(&renewed).unwrap(), package());
}

#[test]
fn gaps_in_what_is_known_about_a_clock() {
    let first = stamp(&package(), Digest::Sha384, year(2027), &key(4));
    let archive = stamp(&first, Digest::Sha512, year(2031), &post_quantum());
    let clock = key_id(&post_quantum()).unwrap();
    let preservation = |policy: Value| verify(&archive, &LongTermOptions { policy, ..options(year(2045)) })["preservation"].clone();
    assert_eq!(preservation(policy(&[])), "preserved");
    for (field, value, expected) in [
        ("checkedThrough", year(2045) - 1, "unproven"), ("checkedThrough", year(2045), "preserved"), ("validUntil", year(2045), "broken"),
        ("validFrom", year(2032), "broken"), ("revokedFrom", year(2045), "broken"), ("revokedFrom", year(2045) + 1, "preserved"),
    ] {
        assert_eq!(preservation(with_key(policy(&[]), &clock, field, value)), expected, "{field} {value}");
    }
    let without = |list: &str, name: &str, value: &str| {
        let mut policy = policy(&[]);
        let rules = policy[list].as_array_mut().unwrap();
        let count = rules.len();
        rules.retain(|rule| rule[name] != value);
        assert_eq!(rules.len(), count - 1);
        policy
    };
    assert_eq!(preservation(without("keys", "keyId", &clock)), "unproven");
    assert_eq!(preservation(without("algorithms", "algorithm", "SHA-512")), "unproven");
    assert_eq!(preservation(without("algorithms", "algorithm", "ML-DSA-65")), "unproven");
    let hash_forbidden = |from| {
        let mut policy = policy(&[]);
        let rule = policy["algorithms"].as_array_mut().unwrap().iter_mut().find(|rule| rule["algorithm"] == "SHA-384").unwrap();
        rule["forbiddenFrom"] = json!(from);
        preservation(policy)
    };
    assert_eq!((hash_forbidden(year(2031)), hash_forbidden(year(2031) + 1)), (json!("broken"), json!("preserved")));
}

#[test]
fn archives_that_somebody_changed() {
    let first = stamp(&package(), Digest::Sha384, year(2027), &key(4));
    let archive = stamp(&first, Digest::Sha512, year(2031), &post_quantum());
    let now = options(year(2045));
    let entries = archive::decode(&archive).unwrap();
    let changed = |change: &dyn Fn(&mut archive::Entries)| {
        let mut entries = entries.clone();
        change(&mut entries);
        archive::encode(&entries).unwrap()
    };
    assert_eq!(changed(&|_| {}), archive);
    for path in entries.keys() {
        let damaged = changed(&|entries| *entries.get_mut(path).unwrap().last_mut().unwrap() ^= 1);
        assert!(verify_long_term(&damaged, &now).is_err(), "{path}");
    }
    // Only the signature of the last one is wrong, everything else fits.
    let damaged = changed(&|entries| *entries.get_mut("timestamps/0002.cose").unwrap().last_mut().unwrap() ^= 1);
    assert_eq!(error(&damaged, &now), "Invalid timestamp signature");
    let extended = changed(&|entries| _ = entries.insert("extra.bin".into(), vec![0]));
    let reordered = changed(&|entries| {
        let second = entries["timestamps/0002.cose"].clone();
        entries.insert("timestamps/0001.cose".into(), second);
    });
    for archive in [extended, reordered] {
        assert!(verify_long_term(&archive, &now).is_err());
    }
    // A time stamp belongs to one package only.
    let other = plain("alfen/signed-negative-scale.alfen");
    assert_ne!(other, package());
    assert!(append_timestamp(&other, &timestamp_request(&package(), Digest::Sha384).unwrap().sign(1, &key(4)).unwrap()).is_err());
    assert!(!is_extension(&other, &archive).unwrap() && is_extension(&first, &archive).unwrap() && !is_extension(&archive, &first).unwrap());
    assert!(is_extension(b"no archive", &archive).is_err() && is_extension(&archive, b"").is_err());
    let report = create_report(&[InputFile::new("renamed.zip", archive)], &ReportOptions::default()).unwrap();
    assert_eq!(report.report().as_json()["sessions"], json!([]));
}

#[test]
fn time_stamps_outside_the_limits() {
    let request = timestamp_request(&package(), Digest::Sha384).unwrap();
    assert!(request.sign(-1, &key(4)).is_err());
    assert_eq!(append_timestamp(&package(), &[0; 65537]).unwrap_err().to_string(), "Timestamp chain limit exceeded");
    for payload in [&b"\xf6"[..], b"\x80", b"\xa0", b"\x01", b""] {
        let token = cose::sign(payload, &key(4), TIMESTAMP_CONTENT_TYPE).unwrap();
        assert!(append_timestamp(&package(), &token).is_err(), "{payload:?}");
    }
    let no_package = archive::encode(&[("extra.bin".to_string(), package())].into()).unwrap();
    assert!(timestamp_request(&no_package, Digest::Sha384).is_err());
    assert!(verify_long_term(&package(), &options(-1)).is_err());
    let itself = stamp(&package(), Digest::Sha384, year(2027), &key(3));
    assert_eq!(error(&itself, &LongTermOptions { time_keys: vec![public(3)], ..options(year(2028)) }), "Ambiguous or non-independent time authority");
    assert_eq!(error(&itself, &options(year(2028))), "Unknown time authority");
    assert_eq!(error(&stamp(&package(), Digest::Sha384, year(2027), &key(4)), &LongTermOptions { time_keys: vec![], ..options(year(2028)) }),
               "Unknown time authority");
}

#[test]
fn a_hybrid_clock_proves_a_time_but_no_measurement() {
    let first = stamp(&plain("meter-keys/historical-session.chargy"), Digest::Sha384, year(2027), &key(4));
    let archive = stamp(&first, Digest::Sha512, year(2031), &hybrid());
    let other = VerificationPolicy { ev_public_keys: Some(json!([])), ..VerificationPolicy::default() };
    let report = verify(&archive, &LongTermOptions { verification: ReplayPolicy::Own(other), ..options(year(2045)) });
    assert_eq!(report["timestamps"][1]["algorithm"], "ML-DSA-44-Ed25519");
    assert_eq!((&report["preservation"], &report["reproduced"], &report["policyMatches"]), (&json!("preserved"), &json!(false), &json!(false)));
    assert!(report.items("measurements").len() > 0);
    assert!(report.items("measurements").all(|row| row["historicalStatus"] == "unproven"), "nobody selected the key of the meter");
    // Both halves of the signature count.
    let mut entries = archive::decode(&archive).unwrap();
    let token = entries["timestamps/0002.cose"].clone();
    for index in [token.len() - 1, token.len() - 200] {
        entries.get_mut("timestamps/0002.cose").unwrap()[index] ^= 1;
        assert_eq!(error(&archive::encode(&entries).unwrap(), &options(year(2045))), "Invalid timestamp signature");
        entries.insert("timestamps/0002.cose".into(), token.clone());
    }
}

/// An RFC 3161 authority does not name a COSE algorithm, but its key counts.
#[test]
fn a_time_stamp_authority_that_endorsed_is_no_clock() {
    let certificate = TsaCertificate::parse(&fixture("time/endorsing-tsa.der")).unwrap();
    // The published test scalar of this certificate.
    let parts = CoseKeyParts { algorithm: Some(CoseAlgorithm::Es256), ..CoseKeyParts::default() };
    let authority = CoseKey::from_private_scalar(CoseCurve::P256, &[11; 32], parts).unwrap();
    assert_eq!(key_id(&certificate.cose_key().unwrap()).unwrap(), key_id(&authority).unwrap());
    let mut trust = quorum(year(2029), 2);
    trust.quorum.as_mut().unwrap().authorities.push(TimeAuthority {
        key_id: certificate.key_id(), holder: "TSA".into(), rfc3161: Some((certificate, "1.2.3.4.1".into())),
    });
    let t = year(2027);
    let rounded = |endorsement: &[u8]| round(&add_endorsement(&package(), endorsement, None).unwrap(), &[], &[(&key(4), t, 10), (&key(5), t + 5, 10)]);
    let mut endorsement = acknowledge(&package(), &authority);
    assert_eq!(error(&rounded(&endorsement), &trust), "Ambiguous or non-independent time authority");
    // Anyone can write its key identifier into a forged endorsement.
    *endorsement.last_mut().unwrap() ^= 1;
    assert_eq!(verify(&rounded(&endorsement), &trust)["preservation"], "preserved");

    // The same holds for a COSE clock, also when it signed after the first round.
    let first = round(&package(), &[], &[(&key(4), t, 10), (&key(5), t + 5, 10)]);
    let later = add_endorsement(&first, &acknowledge(&first, &key(5)), None).unwrap();
    assert_eq!(error(&later, &trust), "Ambiguous or non-independent time authority");
}

#[test]
fn an_endorsement_never_makes_a_package_more_valid() {
    let file = InputFile::new("a.chargy", fixture("meter-keys/historical-session.chargy"));
    let trusted = VerificationPolicy { meter_key_trust: Some(MeterKeyTrust::Bindings(
        json::parse(&fixture_text("meter-keys/historical.key-policy.json")).unwrap())), ..VerificationPolicy::default() };
    let package = packed(file, trusted.clone());
    let trust = PackageTrust { manifest_key: Some(public(3)), ..PackageTrust::default() };
    let replay = reproduce_package(&package, &trust, &ReplayPolicy::Own(trusted)).unwrap();
    assert!(replay.record().is_reproduced());
    let input = EndorsementInput { role: EndorsementRole::Service, replay: Some(replay.record()), application: None, application_check: None,
                                   authority: None, reference: None, claimed_at: None };
    let endorsed = add_endorsement(&package, &create_endorsement(&package, &input, &key(6)).unwrap(), None).unwrap();
    // The reader does not trust the meter, and a service that did changes nothing.
    let of = |archive: &[u8]| {
        let report = verify(&stamp(archive, Digest::Sha384, year(2027), &key(4)), &options(year(2028)));
        ["reproduced", "policyMatches", "preservation", "firstProvenAt", "packageSha512", "measurements", "replayReportSha256"]
            .map(|name| report[name].clone())
    };
    assert_eq!(of(&endorsed), of(&package));
    assert_eq!(of(&endorsed)[0], false);
    assert_eq!(original_package(&endorsed).unwrap(), package);
}

/// The names of vehicle and station, their keys as the reader pins them, and
/// the identifiers of these keys.
fn vehicle_keys() -> (Value, [String; 2]) {
    let record = json::parse(&fixture_text(EV)).unwrap();
    let keys: Vec<Value> = ["electricVehicles", "chargingStations"].iter().flat_map(|list| record.items(list))
        .flat_map(|device| device.items("publicKeys")).map(|key| {
            let mut key = key.clone();
            key["id"] = key["@id"].take();
            key.as_object_mut().unwrap().shift_remove("@id");
            key
        }).collect();
    let ids = [0, 1].map(|i| Digest::Sha256.hex(&from_hex(keys[i].str_at("value").unwrap()).unwrap()));
    (json!(keys), ids)
}

fn vehicle_policy() -> VerificationPolicy {
    VerificationPolicy { ev_public_keys: Some(vehicle_keys().0), ..VerificationPolicy::default() }
}

/// Evaluated in 2040, when the algorithms are still fine.
fn vehicle_options() -> LongTermOptions {
    let (_, ids) = vehicle_keys();
    let binding = |profile: &str, role: &str, subject: &str, id: &str| {
        json!({ "profile": profile, "role": role, "subject": subject, "keyId": id, "validFrom": year(2020), "validUntil": year(2040) })
    };
    let bindings: Vec<_> = ["measurement", "confirmation", "clockComparison", "scheduledReading"].iter().flat_map(|profile| {
        let station = if *profile == "scheduledReading" { "chargingStation" } else { "stationCountersignature" };
        [binding(profile, "electricVehicle", "urn:ev:fixture:1", &ids[0]), binding(profile, station, "urn:evse:fixture:1", &ids[1])]
    }).collect();
    let mut policy = policy(&ids);
    for rule in policy["algorithms"].as_array_mut().unwrap() {
        if rule["algorithm"] == "ES384" {
            (rule["deprecatedFrom"], rule["forbiddenFrom"]) = (Value::Null, Value::Null);
        } else if rule["algorithm"] == "ECDSA-secp256r1-SHA256" {
            rule["forbiddenFrom"] = json!(year(2027) + 1);
        }
    }
    LongTermOptions { policy, history: Some(json!({ "bindings": bindings })), verification: ReplayPolicy::Own(vehicle_policy()),
                      ..options(year(2040)) }
}

fn vehicle(text: String, at: i64) -> Vec<u8> {
    stamp(&packed(InputFile::new("ev.json", text), vehicle_policy()), Digest::Sha384, at, &key(4))
}

fn by_role<'a>(report: &'a Value, role: &str) -> Vec<&'a Value> {
    report.items("signatures").filter(|row| row["role"] == role).collect()
}

#[test]
fn receipts_of_a_vehicle_need_selected_signers() {
    let (_, ids) = vehicle_keys();
    let archive = vehicle(fixture_text(EV), year(2027));
    let options = vehicle_options();
    let report = verify(&archive, &options);
    assert_eq!(report["reproduced"], true);
    for profile in ["measurement", "confirmation", "clockComparison", "scheduledReading"] {
        let row = report.items("signatures").find(|row| row["profile"] == profile && row["role"] != "stationCountersignature").unwrap();
        assert_eq!((&row["historicalStatus"], &row["atEvaluation"]["algorithm"]), (&json!("supported"), &json!("forbidden")), "{profile}");
        assert_eq!(row.str_at("payloadSha256").unwrap().len(), 64);
    }
    let counter = by_role(&report, "stationCountersignature");
    assert!(!counter.is_empty() && counter.iter().all(|row| row["historicalStatus"] == "supported" && row["keyId"] == ids[1]));

    let supported = |options: &LongTermOptions| verify(&archive, options).items("signatures").filter(|row| row["historicalStatus"] == "supported").count();
    assert!(supported(&options) > 4);
    // The record contains the same keys, but that proves nothing.
    assert_eq!(supported(&LongTermOptions { verification: ReplayPolicy::default(), ..options.clone() }), 0);
    assert_eq!(supported(&LongTermOptions { history: Some(json!({ "bindings": [] })), ..options.clone() }), 0);

    let with_policy = |field, value| verify(&archive, &LongTermOptions { policy: with_key(options.policy.clone(), &ids[0], field, value), ..options.clone() });
    let revoked = with_policy("revokedFrom", year(2026));
    assert!(by_role(&revoked, "electricVehicle").iter().all(|row| row["historicalStatus"] == "rejected"));
    assert!(by_role(&revoked, "stationCountersignature").iter().all(|row| row["reason"] == "primary-rejected"));
    let later = with_policy("revokedFrom", year(2027) + 1);
    let row = by_role(&later, "electricVehicle")[0];
    assert_eq!((&row["historicalStatus"], &row["atEvaluation"]["key"]), (&json!("supported"), &json!("revoked")));
    let stale = with_policy("checkedThrough", year(2027) - 1);
    let row = by_role(&stale, "electricVehicle")[0];
    assert_eq!((&row["historicalStatus"], &row["atProof"]["key"]), (&json!("unproven"), &json!("stale")));
    assert!(by_role(&stale, "stationCountersignature").iter().all(|row| row["reason"] == "primary-unproven"));
}

#[test]
fn receipts_are_judged_at_their_own_time() {
    let options = vehicle_options();
    // Proven to exist before it claims to have happened.
    let early = verify(&vehicle(fixture_text(EV), year(2025)), &options);
    assert_eq!(early["signatures"][0]["historicalStatus"], "chronologyConflict");
    let at = &early["signatures"][0]["atEvent"]["at"];
    let archive = vehicle(fixture_text(EV), year(2027));
    let history = |change: &dyn Fn(&mut Vec<Value>)| {
        let mut history = options.history.clone().unwrap();
        change(history["bindings"].as_array_mut().unwrap());
        verify_long_term(&archive, &LongTermOptions { history: Some(history), ..options.clone() }).map(|report| report.as_json().clone())
    };
    let ended = history(&|bindings| bindings.iter_mut().for_each(|binding| binding["validUntil"] = at.clone())).unwrap();
    assert_eq!((&ended["signatures"][0]["historicalStatus"], &ended["signatures"][0]["reason"]), (&json!("unproven"), &json!("missing-binding")));
    assert!(history(&|bindings| bindings.push(bindings[0].clone())).is_err());
    assert!(history(&|bindings| bindings[0]["keyId"] = "".into()).is_err());
    let extended = json!({ "bindings": [], "ignored": true });
    assert!(verify_long_term(&archive, &LongTermOptions { history: Some(extended), ..options.clone() }).is_err());

    let (text, reasons) = (fixture_text(EV), |report: &Value| report.items("signatures").map(|row| row["reason"].clone()).collect::<Vec<_>>());
    assert!(text.contains("48000.000"));
    let altered = verify(&vehicle(text.replace("48000.000", "48001.000"), year(2027)), &options);
    assert!(reasons(&altered).contains(&json!("signature-failed")));
    let mut unknown = json::parse(&text).unwrap();
    unknown["chargingSessions"][0]["evConfirmations"][0]["signatures"][0]["keyId"] = "unavailable".into();
    let unknown = verify(&vehicle(unknown.to_string(), year(2027)), &options);
    let row = unknown.items("signatures").find(|row| row["signature"] == "unknownPublicKey").unwrap();
    assert_eq!(row["historicalStatus"], "unproven");
    let bare = packed(InputFile::new("ev.json", text), vehicle_policy());
    assert_eq!(verify(&bare, &options)["signatures"][0]["reason"], "missing-proof");
}

/// Every format states what its signer signed, and nobody is trusted for that.
#[test]
fn signers_of_all_formats() {
    let none = |now| LongTermOptions { history: Some(json!({ "bindings": [] })), ..options(now) };
    for (path, profile) in [
        ("format-audit/edl.xml", "EMHCrypt01"), ("chargeIT/chargeIT-Testdata-02.chargy", "EMHCrypt01"),
        ("chargeIT/bsm/bsm-ws36a-good.json", "BSMCrypt01"), ("Mennekes/test1.xml", "Mennekes"),
        ("edl40/edl40plus-sml-within-safe-xml-container-01.xml", "EDL_40_P"), ("pcdf/pcdf-valid-session-01.pcdf", "PCDF"),
        ("alfen/signed-negative-scale.alfen", "Alfen"), ("ChargePoint/0024b1000002e300_2_123017065_withPublicKey.zip", "ChargePoint"),
    ] {
        let report = verify(&stamp(&plain(path), Digest::Sha384, year(2027), &key(4)), &none(year(2028)));
        let row = &report["signatures"][0];
        assert_eq!((row.str_at("profile"), row.str_at("role")),
                   (Some(profile), Some(if profile == "ChargePoint" { "stationSession" } else { "meter" })), "{path}");
        assert_eq!((&row["historicalStatus"], &row["reason"]), (&json!("unproven"), &json!("incomplete-history")), "{path}");
        assert_eq!(row.str_at("keyId").unwrap().len(), 64);
    }

    // With a known key and a binding, the readings of a meter are supported.
    let archive = stamp(&plain("alfen/signed-negative-scale.alfen"), Digest::Sha384, year(2027), &key(4));
    let first = verify(&archive, &none(year(2028)))["signatures"][0].clone();
    let statuses = |subject: &Value| {
        let bindings = json!({ "bindings": [{ "profile": "Alfen", "role": "meter", "subject": subject, "keyId": first["keyId"],
                                              "validFrom": 0, "validUntil": year(2060) }] });
        let report = verify(&archive, &LongTermOptions { policy: policy(&[first["keyId"].as_str().unwrap().into()]), history: Some(bindings),
                                                         ..options(year(2028)) });
        assert_eq!(report["unassessedReadings"], 0);
        report.items("signatures").map(|row| row["historicalStatus"].clone()).collect::<Vec<_>>()
    };
    assert_eq!(statuses(&first["subject"]), ["supported", "supported"]);
    assert_eq!(statuses(&json!("wrong")), ["unproven", "unproven"]);
    // Without a history nobody looks at them, and the report says so.
    assert_eq!(verify(&archive, &options(year(2028)))["unassessedReadings"], 2);
}

#[test]
fn the_payload_of_a_reading_is_hashed_again() {
    let vector = json::parse(&fixture_text("format-audit/gdf.json")).unwrap();
    let replay = |first: &Value| {
        let mut values: Value = vector.items("readings").map(|reading| json!({
            "timestamp": reading["timestamp"], "value": reading["value"], "signatures": [{ "r": reading["r"], "s": reading["s"] }],
            "result": { "status": 5, "keyId": "forged" },
        })).collect();
        values[0]["value"] = first.clone();
        let record = json!({
            "@id": "test", "@context": "https://open.charging.cloud/contexts/CTR+json",
            "begin": values[0]["timestamp"], "end": values[1]["timestamp"],
            "chargingStations": [{ "@id": "station", "energyMeters": [{ "@id": "METER12345", "publicKeys": [
                { "algorithm": "secp256r1", "value": vector["publicKey"] }] }] }],
            "chargingSessions": [{
                "@id": "s", "@context": "https://open.charging.cloud/contexts/SessionSignatureFormats/GDFCrypt01+json",
                "authorizationStart": { "@id": "ab12", "timestamp": "2023-11-14T22:13:20+00:00" },
                "measurements": [{ "name": "ENERGY_TOTAL", "energyMeterId": "METER12345", "obis": "0100010800ff", "unit": "Wh",
                                   "unitEncoded": 30, "scale": -1, "values": values }],
            }],
        });
        let key_hash = Digest::Sha256.hex(&from_hex(vector.str_at("publicKey").unwrap()).unwrap());
        let binding = json!({ "profile": "GDFCrypt01", "role": "meter", "subject": "METER12345", "keyId": key_hash, "validFrom": 0,
                              "validUntil": year(2027) });
        let archive = stamp(&packed(InputFile::new("gdf.json", record.to_string()), VerificationPolicy::default()), Digest::Sha384,
                            year(2027), &key(4));
        verify(&archive, &LongTermOptions { policy: policy(&[key_hash]), history: Some(json!({ "bindings": [binding] })), ..options(year(2028)) })
    };
    let valid = replay(&vector["readings"][0]["value"]);
    let hashes: Vec<_> = valid.items("signatures").map(|row| row["payloadSha256"].clone()).collect();
    assert_eq!(hashes, vector.items("readings").map(|reading| reading["sha256"].clone()).collect::<Vec<_>>());
    assert!(valid.items("signatures").all(|row| row["historicalStatus"] == "supported"));
    let altered = replay(&json!("0"));
    assert!(altered.items("signatures").all(|row| row["path"] != "/measurements/0/values/0"));
    assert!(altered["unassessedReadings"].as_i64().unwrap() > 0);
}

#[test]
fn a_record_cannot_choose_the_time_of_a_signed_session() {
    let original = json::parse(&fixture_text("ChargePoint/0024b1000002e300_2.chargy")).unwrap();
    let first = |end: Option<&str>| {
        let mut record = original.clone();
        if let Some(end) = end {
            record["chargingSessions"][0]["end"] = end.into();
        }
        let archive = packed(InputFile::new("cp.chargy", record.to_string()), VerificationPolicy::default());
        verify(&archive, &LongTermOptions { history: Some(json!({ "bindings": [] })), ..options(year(2028)) })["signatures"][0].clone()
    };
    assert_eq!(first(None)["atEvent"]["at"], 1_581_772_802_000_i64);
    for end in ["2020-02-15T13:20:01Z", "2020-02-30T00:00:00Z", "2020-02-15T13:20:02"] {
        let row = first(Some(end));
        assert_eq!((&row["atEvent"], &row["reason"], &row["historicalStatus"]), (&Value::Null, &json!("missing-time"), &json!("unproven")), "{end}");
    }
}

#[test]
fn rounds_need_their_rules_and_their_keys() {
    let t = year(2027);
    let (a, b, rotated) = (key(4), key(5), key(6));
    let first = round(&package(), &[], &[(&a, t, 10), (&b, t + 5, 10)]);
    let now = quorum(year(2029), 2);
    let report = verify(&first, &now);
    assert_eq!((&report["firstProvenAt"], &report["preservation"]), (&json!(t + 15), &json!("preserved")));
    assert!(verify_long_term(&first, &LongTermOptions { quorum: None, ..now.clone() }).is_err());
    assert!(verify_long_term(&first, &LongTermOptions { history: None, ..now.clone() }).is_err());
    assert!(verify_long_term(&first, &LongTermOptions { time_keys: vec![public(3)], ..now.clone() }).is_err());
    let same_holder = verify(&round(&package(), &[], &[(&a, t, 1), (&rotated, t, 1)]), &now);
    assert_eq!((&same_holder["preservation"], &same_holder["firstProvenAt"]), (&json!("unproven"), &Value::Null));

    // The key has to be valid over the whole interval, and until now.
    let id = key_id(&b).unwrap();
    for (field, value, expected) in [
        ("validFrom", t - 4, "broken"), ("validFrom", t - 5, "preserved"), ("revokedFrom", year(2029), "broken"),
        ("revokedFrom", year(2029) + 1, "preserved"), ("checkedThrough", t, "unproven"), ("validUntil", year(2029), "broken"),
    ] {
        let report = verify(&first, &LongTermOptions { policy: with_key(policy(&[]), &id, field, value), ..now.clone() });
        assert_eq!(report["preservation"], expected, "{field} {value}");
    }

    // A vote for another request, and one in the name of somebody else.
    let request = time_round_request(&package(), &[], Digest::Sha384).unwrap();
    let vote = request.sign(t, 0, &a).unwrap();
    let target = TimeTarget { kind: TimeTargetKind::Reading, session: 0, path: "/bad".into(), sha256: "0".repeat(64) };
    let other = time_round_request(&package(), &[target], Digest::Sha384).unwrap();
    assert_eq!(error(&append_time_round(&package(), &other, vec![vote.clone()]).unwrap(), &now), "Wrong time round commitment");
    let swapped = TimeToken { key_id: key_id(&b).unwrap(), ..vote.clone() };
    assert_eq!(error(&append_time_round(&package(), &request, vec![swapped]).unwrap(), &now), "Invalid time round signature");
    assert!(append_time_round(&package(), &request, vec![]).is_err() && append_time_round(&package(), &request, vec![vote.clone(), vote.clone()]).is_err());
    assert!(append_time_round(&first, &request, vec![vote]).is_err());
    // Another first round under the same second one.
    let mut entries = archive::decode(&round(&first, &[], &[(&a, t + 100, 1)])).unwrap();
    let replacement = archive::decode(&round(&package(), &[], &[(&a, t, 2)])).unwrap();
    entries.insert("rounds/0001.json".into(), replacement["rounds/0001.json"].clone());
    let error = time_round_request(&archive::encode(&entries).unwrap(), &[], Digest::Sha384).unwrap_err().to_string();
    assert_eq!(error, "Time round does not bind the full archive");
}

#[test]
fn a_fresh_round_settles_later() {
    let now = year(2029);
    let of = |archive: &[u8], now| {
        let report = verify(archive, &quorum(now, 2));
        assert_eq!(report["firstProvenAt"].is_null(), report["timeRounds"][0]["status"] != "preserved");
        report["timeRounds"][0]["reason"].clone()
    };
    let round = |first, second| round(&package(), &[], &[(&key(4), first, 10), (&key(5), second, 10)]);
    let fresh = round(now - 5, now - 3);
    assert_eq!((of(&fresh, now), of(&fresh, now + 6), of(&fresh, now + 7)), (json!("NOT_YET_SETTLED"), json!("NOT_YET_SETTLED"), json!("QUORUM_MET")));
    // Freshness hides neither a wrong clock nor a conflict.
    assert_eq!(of(&round(now - 5, now + 1), now), "FUTURE_TIME");
    assert_eq!(of(&round(now - 100, now - 3), now), "TIME_CONFLICT");
}

#[test]
fn what_a_round_dates_is_looked_up_again() {
    let (t, now) = (year(2027), quorum(year(2029), 2));
    let targets = time_targets(&verify(&package(), &now)).unwrap();
    assert!(targets.iter().any(|target| target.kind == TimeTargetKind::Reading));
    let votes = [(&key(4), t, 0), (&key(5), t, 0)];
    let result = |report: &Value| report.items("timeDecisions").find(|decision| decision["ruleId"] == "Time.Target").unwrap()["result"].clone();
    assert_eq!(result(&verify(&round(&package(), &targets, &votes), &now)), "supported");
    assert_eq!(result(&verify(&round(&package(), &targets, &votes[..1]), &now)), "unproven");
    let forged: Vec<_> = targets.iter().map(|target| TimeTarget { sha256: "f".repeat(64), ..target.clone() }).collect();
    assert_eq!(error(&round(&package(), &forged, &votes), &now), "Unknown or substituted time target");
    let moved = TimeTarget { session: 1, ..targets[0].clone() };
    assert_eq!(error(&round(&package(), &[moved], &votes), &now), "Unknown or substituted time target");

    // Receipts of a vehicle state their own time, which a round can contradict.
    let vehicle = plain(EV);
    let targets = time_targets(&verify(&vehicle, &now)).unwrap();
    let has = |kind, part: &str| targets.iter().any(|target| target.kind == kind && target.path.contains(part));
    assert!(has(TimeTargetKind::Event, "evConfirmations") && has(TimeTargetKind::Signature, "stationCountersignatures"));
    let early = verify(&round(&vehicle, &targets, &[(&key(4), year(2025), 1), (&key(5), year(2025), 1)]), &now);
    assert_eq!(result(&early), "chronologyConflict");
}

/// The decision about a meter stays the same through two generations of clocks.
#[test]
fn a_historical_reading_survives_a_hybrid_renewal() {
    let bindings = json::parse(&fixture_text("meter-keys/historical.key-policy.json")).unwrap();
    let meter = bindings["bindings"][0]["key"].str_at("id").unwrap().to_string();
    let own = VerificationPolicy { meter_key_trust: Some(MeterKeyTrust::Bindings(bindings)), ..VerificationPolicy::default() };
    let package = packed(InputFile::new("a.chargy", fixture("meter-keys/historical-session.chargy")), own.clone());
    let now = LongTermOptions { policy: policy(&[meter]), verification: ReplayPolicy::Own(own), ..quorum(year(2045), 2) };
    let targets = time_targets(&verify(&package, &now)).unwrap();
    assert_eq!(targets[0].kind, TimeTargetKind::Reading);
    let t = parse_date("2027-01-01T00:00:00Z").unwrap();
    let first = round(&package, &targets, &[(&key(4), t, 3), (&key(5), t, 4)]);
    let renewed = round(&first, &[], &[(&post_quantum(), year(2031), 1), (&hybrid(), year(2031), 1)]);
    let report = verify(&renewed, &now);
    let row = &report["measurements"][0];
    assert_eq!((&row["historicalStatus"], &row["atProof"]["at"]), (&json!("supported"), &json!(t + 4)));
    assert_eq!((&report["timeRounds"][0]["status"], &report["preservation"]), (&json!("renewalRequired"), &json!("preserved")));
    assert!(report.items("timeDecisions").filter(|decision| decision["ruleId"] == "Time.Target").all(|decision| decision["result"] == "supported"));
    assert_ne!(verify(&first, &now)["measurements"][0]["historicalStatus"], "supported", "not renewed");
}

/// What the signer of an endorsement can state, and what nobody accepts.
#[test]
fn claims_of_an_endorser() {
    let package = package();
    let claim = |change: &dyn Fn(&mut Value)| {
        let mut claim = json!({
            "@context": ENDORSEMENT_CONTEXT, "packageDigest": Digest::Sha512.labelled(&package), "role": "officer", "statement": "acknowledged",
            "replay": null, "applicationCheck": null, "authority": null, "reference": null, "claimedAt": null,
        });
        change(&mut claim);
        add_endorsement(&package, &cose::sign(&to_cbor(&claim).unwrap(), &key(5), ENDORSEMENT_CONTENT_TYPE).unwrap(), None)
    };
    assert!(claim(&|_| {}).is_ok());
    for (name, value, expected) in [
        ("@context", json!("https://example.org/v2"), false), ("authority", json!(" Eichamt"), false), ("authority", json!("Eichamt"), true),
        ("authority", json!("x".repeat(257)), false), ("authority", json!("x".repeat(256)), true), ("reference", json!("AZ\n4711"), false),
        ("claimedAt", json!(-1), false), ("claimedAt", json!(0), true), ("statement", json!("replayed"), false), ("role", json!("auditor"), false),
        ("role", json!("service"), false), ("extra", json!(1), false),
    ] {
        assert_eq!(claim(&|claim| claim[name] = value.clone()).is_ok(), expected, "{name} {value}");
    }
    for name in ["authority", "applicationCheck", "replay", "claimedAt"] {
        assert!(claim(&|claim| _ = claim.as_object_mut().unwrap().shift_remove(name)).is_err(), "{name}");
    }
    let hash = Digest::Sha512.hex(&package);
    for algorithm in [Digest::Sha256, Digest::Sha384, Digest::Sha512] {
        assert!(claim(&|claim| claim["packageDigest"] = algorithm.labelled(&package).into()).is_ok());
        assert!(claim(&|claim| claim["packageDigest"] = algorithm.labelled(b"other").into()).is_err());
    }
    for digest in [format!("sha-512:{hash}"), format!("SHA512:{hash}"), format!("SHA-512:{}", &hash[1..]), format!("SHA-512:{}", hash.to_uppercase()),
                   format!("SHA-512 {hash}"), format!("SHA-384:{hash}"), format!(":{hash}"), hash.clone(), "SHA-512:".into(), format!("MD5:{}", &hash[..32])] {
        assert!(claim(&|claim| claim["packageDigest"] = digest.clone().into()).is_err(), "{digest}");
    }

    // A replay by another implementation, which describes its own application.
    let dotnet = json!({ "name": "ChargyCore.NET", "version": "1.0.0" });
    let server = json!({ "application": { "name": "Service", "version": "1" }, "runtime": { "kind": "other", "description": ".NET 10" } });
    let describe = |software: &Value| ApplicationIdentity::new(&server, &Software::read(Some(software), "test").unwrap()).unwrap().as_json().clone();
    let replay = json!({
        "reproduced": false, "reportMatches": false, "policyMatches": true, "findingsMatch": true, "originalReportDigest": Digest::Sha256.labelled(b"a"),
        "actualReportDigest": Digest::Sha256.labelled(b"b"), "archivedPolicyDigest": Digest::Sha256.labelled(b"c"), "manifestSignature": "unsigned",
        "implementation": dotnet, "application": describe(&dotnet),
    });
    let replayed = |change: &dyn Fn(&mut Value)| claim(&|claim| {
        (claim["role"], claim["statement"], claim["replay"]) = ("service".into(), "replayed".into(), replay.clone());
        change(&mut claim["replay"]);
    });
    let accepted = replayed(&|_| {}).unwrap();
    assert_eq!(verify_endorsements(&accepted, &[(EndorsementRole::Service, public(5))]).unwrap()[0].signature, EndorsementSignature::Verified);
    let own = describe(&Software::this().to_json());
    let other_version = describe(&json!({ "name": "ChargyCore.NET", "version": "1.0.1" }));
    for (name, value) in [("application", own), ("application", other_version), ("manifestSignature", "maybe".into()), ("reproduced", true.into()),
                          ("implementation", json!({ "name": "ChargyCore.NET" }))] {
        assert!(replayed(&|replay| replay[name] = value.clone()).is_err(), "{name} {value}");
    }
    assert!(replayed(&|replay| _ = replay.as_object_mut().unwrap().shift_remove("implementation")).is_err());
}

/// An endorsement about the application of a package names its release.
#[test]
fn the_release_an_endorser_has_found() {
    let [bundle, styles] = [("app.js", b"bundle"), ("app.css", b"styles")].map(|(path, data)| application_artifact(path, data).unwrap());
    let application = json!({ "application": { "name": "App", "version": "1.6.0" }, "runtime": { "kind": "browser" }, "artifacts": [bundle] });
    let file = InputFile::new("a.chargy", fixture("meter-keys/historical-session.chargy"));
    let package = create_package(&[file], &PackageOptions { application: Some(application), ..PackageOptions::default() }).unwrap();
    const URI: &str = "https://example.org/app/1.6.0/release.json";
    const DOCUMENT: &[u8] = b"published release";
    let release = json!({ "name": "App", "version": "1.6.0", "artifacts": [bundle, styles] });
    fn input(result: ApplicationCheckResult, release: Option<&Value>) -> EndorsementInput<'_> {
        let check = ApplicationCheck { result, release, reference_uri: URI, reference_document: DOCUMENT };
        EndorsementInput { role: EndorsementRole::Officer, replay: None, application: None, application_check: Some(check),
                           authority: Some("Eichamt"), reference: Some("AZ 1"), claimed_at: Some(year(2026)) }
    }
    use ApplicationCheckResult::{KnownRelease, UnknownRelease};
    let preview = preview_endorsement(&package, &input(KnownRelease, Some(&release))).unwrap();
    assert_eq!(preview.as_json()["applicationCheck"], json!({
        "result": "knownRelease", "release": { "name": "App", "version": "1.6.0", "commit": null, "artifacts": [styles, bundle] },
        "reference": { "uri": URI, "digest": Digest::Sha512.labelled(DOCUMENT) },
    }));
    assert!(preview_endorsement(&package, &input(UnknownRelease, None)).is_ok());
    assert!(preview_endorsement(&package, &input(KnownRelease, None)).is_err() && preview_endorsement(&package, &input(UnknownRelease, Some(&release))).is_err());
    // What was shown is what is signed.
    let signed = create_endorsement(&package, &input(KnownRelease, Some(&release)), &key(5)).unwrap();
    let archive = add_endorsement(&package, &signed, None).unwrap();
    assert_eq!(verify_endorsements(&archive, &[]).unwrap()[0].claim, preview);

    for (name, value) in [("version", json!("1.6.1")), ("name", json!("Other")), ("commit", json!("a".repeat(40))), ("artifacts", json!([styles])),
                          ("artifacts", json!([application_artifact("app.js", b"other!").unwrap()]))] {
        let mut other = release.clone();
        other[name] = value;
        let error = preview_endorsement(&package, &input(KnownRelease, Some(&other))).unwrap_err().to_string();
        assert!(error.contains("is not the release"), "{name}: {error}");
        // Neither can anyone store it who signs without this library.
        let mut claim = preview.as_json().clone();
        let mut stated = preview.as_json()["applicationCheck"]["release"].clone();
        stated[name] = other[name].clone();
        claim["applicationCheck"]["release"] = stated;
        let forged = cose::sign(&to_cbor(&claim).unwrap(), &key(5), ENDORSEMENT_CONTENT_TYPE).unwrap();
        assert!(add_endorsement(&package, &forged, None).is_err(), "{name}");
    }
    let mut unsorted = preview.as_json().clone();
    unsorted["applicationCheck"]["release"]["artifacts"] = json!([bundle, styles]);
    let unsorted = cose::sign(&to_cbor(&unsorted).unwrap(), &key(5), ENDORSEMENT_CONTENT_TYPE).unwrap();
    assert!(add_endorsement(&package, &unsorted, None).unwrap_err().to_string().contains("canonical form"));
}

#[test]
fn a_refusal_keeps_the_report_of_its_signer() {
    let package = plain("meter-keys/historical-session.chargy");
    let trust = PackageTrust { manifest_key: Some(public(3)), ..PackageTrust::default() };
    let other = VerificationPolicy { ev_public_keys: Some(json!([])), ..VerificationPolicy::default() };
    let refused = reproduce_package(&package, &trust, &ReplayPolicy::Own(other)).unwrap();
    let input = EndorsementInput { role: EndorsementRole::Service, replay: Some(refused.record()), application: None, application_check: None,
                                   authority: None, reference: None, claimed_at: None };
    let refusal = create_endorsement(&package, &input, &key(5)).unwrap();
    // Before and after a round the same rules apply.
    for archive in [package.clone(), round(&package, &[], &[(&key(4), year(2027), 1)])] {
        assert!(add_endorsement(&archive, &refusal, None).unwrap_err().to_string().contains("requires the replayed report"));
        assert!(add_endorsement(&archive, &refusal, Some(&refused.original_report)).is_err());
        let endorsed = add_endorsement(&archive, &refusal, Some(&refused.actual_report)).unwrap();
        let assessment = &verify_endorsements(&endorsed, &[(EndorsementRole::Service, public(5))]).unwrap()[0];
        assert_eq!((assessment.signature, assessment.report.as_ref()), (EndorsementSignature::Verified, Some(&refused.actual_report)));
        assert_eq!(report_differences(&refused.original_report, &refused.actual_report), (refused.differences.clone(), false));
        let path = archive::decode(&endorsed).unwrap().into_keys().find(|path| path.ends_with("report.json")).unwrap();
        let changed = |change: &dyn Fn(&mut archive::Entries)| {
            let mut entries = archive::decode(&endorsed).unwrap();
            change(&mut entries);
            verify_endorsements(&archive::encode(&entries).unwrap(), &[])
        };
        assert!(changed(&|entries| _ = entries.remove(&path)).is_err());
        assert!(changed(&|entries| _ = entries.remove(&path.replace("report.json", "cose"))).is_err());
        assert!(changed(&|entries| _ = entries.insert("endorsements/0009.report.json".into(), vec![0])).is_err());
        // Even the signer cannot store another form of the same report.
        let spaced = format!("{} ", refused.actual_report.to_text()).into_bytes();
        let mut claim = assessment.claim.as_json().clone();
        claim["replay"]["actualReportDigest"] = Digest::Sha256.labelled(&spaced).into();
        let signed = cose::sign(&to_cbor(&claim).unwrap(), &key(5), ENDORSEMENT_CONTENT_TYPE).unwrap();
        let error = changed(&|entries| {
            entries.insert(path.clone(), spaced.clone());
            entries.insert(path.replace("report.json", "cose"), signed.clone());
        }).unwrap_err();
        assert!(error.to_string().contains("canonical"), "{error}");
    }
    assert_eq!(canonical(refused.actual_report.as_json()), refused.actual_report.to_text());
}

#[test]
fn rfc3161_evidence_has_one_encoding() {
    let (certificate, token) = (fixture("time/ec-tsa.der"), fixture("time/ec-response.tsr"));
    let data = fixture("time/ec-request.json");
    let authority = TsaCertificate::parse(&certificate).unwrap();
    let verify = |authority: &TsaCertificate, token: &[u8]| authority.verify(token, &data, "1.2.3.4.1");
    assert!(verify(&authority, &token).is_ok());
    assert!(verify(&authority, &[&token[..], &[0]].concat()).is_err());
    assert!(verify(&authority, &[0; 65537]).is_err() && verify(&authority, &[]).is_err());
    // The same key in another certificate is another authority.
    let mut other = certificate;
    *other.last_mut().unwrap() ^= 1;
    let other = TsaCertificate::parse(&other).unwrap();
    assert_eq!(other.key_id(), authority.key_id());
    assert!(verify(&other, &token).is_err());
}
