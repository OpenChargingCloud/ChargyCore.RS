/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Evidence packages and the application identity inside them, above all those
//! that somebody rewrote consistently.

use super::archive::Entries;
use super::testing::{key, public, year};
use super::*;
use crate::json::{canonical, json, JsonExt};
use crate::testing::fixture;
use crate::InputFile;

const SESSION: &str = "meter-keys/historical-session.chargy";
const IDENTITY: &str = "software/application.json";
const CORE: &str = "ChargyCore.RS";

fn session() -> InputFile {
    InputFile::new("historical-session.chargy", fixture(SESSION))
}

fn application() -> Value {
    json!({
        "application": { "name": "ChargyWebApp", "version": "1.6.0", "commit": "1dd335cafde5f4906638214338f1a478782b4b21" },
        "components": [{ "name": "@open-charging-cloud/wwcp-poi", "version": "0.8.0" }, { "name": "@open-charging-cloud/chargy-gui", "version": "0.8.1" }],
        "artifacts": [application_artifact("index.html", b"\x01").unwrap(), application_artifact("app-bundle.js", b"bundle").unwrap()],
        "runtime": { "kind": "browser" }, "origin": "https://chargy.charging.cloud",
    })
}

fn identified() -> PackageOptions {
    PackageOptions { application: Some(application()), ..PackageOptions::default() }
}

fn unsigned() -> PackageTrust {
    PackageTrust { allow_unsigned: true, ..PackageTrust::default() }
}

fn open(package: &[u8]) -> Result<EvidencePackage> {
    open_package(package, &unsigned())
}

fn error(package: &[u8]) -> String {
    open(package).unwrap_err().to_string()
}

/// Changes parts of an unsigned package, and its manifest so that it fits.
fn rewrite(package: &[u8], change: impl Fn(&mut Entries, &mut Value)) -> Vec<u8> {
    let mut entries = archive::decode(package).unwrap();
    let mut manifest = json::parse(std::str::from_utf8(&entries["manifest.json"]).unwrap()).unwrap();
    change(&mut entries, &mut manifest);
    for artifact in manifest["artifacts"].as_array_mut().unwrap() {
        let Some(data) = artifact.str_at("path").and_then(|path| entries.get(path)) else { continue };
        artifact["length"] = json!(data.len());
        artifact["sha384"] = Digest::Sha384.hex(data).into();
    }
    manifest["policySha256"] = Digest::Sha256.hex(&entries["policies/verification.json"]).into();
    entries.insert("manifest.json".into(), canonical(&manifest).into_bytes());
    entries.insert("manifest.mcbor".into(), to_cbor(&manifest).unwrap());
    archive::encode(&entries).unwrap()
}

#[test]
fn a_rewritten_manifest_does_not_help_a_forger() {
    let plain = create_package(&[session()], &PackageOptions::default()).unwrap();
    assert_eq!(rewrite(&plain, |_, _| {}), plain);
    let replaced = |path: &'static str, data: &'static [u8]| rewrite(&plain, |entries, _| _ = entries.insert(path.into(), data.to_vec()));
    assert_eq!(error(&replaced("reports/decisions.json", br#"{"decisions":[]}"#)), "The decision log is not the one of the report");
    assert!(error(&replaced("inputs/0001.bin", b"other")).contains("inputs/0001.bin is not the file of the report"));
    assert_eq!(error(&replaced("reports/verification.json", b"{}")), "The parts of the package are not those of its report");
    assert_eq!(error(&replaced("policies/verification.json", b"{ }")), "Non-canonical policy");
    assert_eq!(error(&replaced("policies/verification.json", br#"{"a":1,"a":1}"#)), "Duplicate JSON property key: a");

    // Only a report with an audit names the policy, others let the reader notice it at the replay.
    let audited = PackageOptions { report: ReportOptions { audit: true, ..ReportOptions::default() }, ..PackageOptions::default() };
    let audited = create_package(&[session()], &audited).unwrap();
    let policy = VerificationPolicy { ev_public_keys: Some(json!([])), ..VerificationPolicy::default() }.archive().unwrap();
    let other_policy = |package: &[u8]| {
        rewrite(package, |entries, _| _ = entries.insert("policies/verification.json".into(), policy.clone().into_bytes()))
    };
    assert_eq!(error(&other_policy(&audited)), "The policy is not the one of the report");
    let replay = reproduce_package(&other_policy(&plain), &unsigned(), &ReplayPolicy::default()).unwrap();
    assert!(!replay.record().policy_matches() && !replay.record().is_reproduced());

    // Somebody who knows the policy of an audit can repeat it from the package alone.
    let approved = VerificationPolicy::default().sha256().unwrap();
    assert_eq!(open(&audited).unwrap().report.version(), 7);
    assert!(reproduce_package(&audited, &unsigned(), &ReplayPolicy::Approved(approved)).unwrap().record().is_reproduced());

    // A signed package cannot be rewritten at all.
    let signed = create_package(&[session()], &PackageOptions { manifest_key: Some(key(3)), ..PackageOptions::default() }).unwrap();
    let trust = PackageTrust { manifest_key: Some(public(3)), ..PackageTrust::default() };
    assert!(open_package(&signed, &trust).is_ok());
    let changed = rewrite(&signed, |_, manifest| manifest["createdAt"] = "2026-01-01T00:00:00.000Z".into());
    assert!(open_package(&changed, &trust).unwrap_err().to_string().starts_with("Invalid signature for"));
    let stripped = rewrite(&signed, |entries, _| _ = entries.remove("manifest.cose"));
    assert!(open(&stripped).is_ok());
    assert!(open_package(&stripped, &PackageTrust { allow_unsigned: true, ..trust }).is_err(), "no downgrade");
}

#[test]
fn files_keep_their_order_and_names() {
    let software = SoftwareEvidence { build_manifest: Some(br#"{"build":1}"#.to_vec()), ..SoftwareEvidence::default() };
    let options = PackageOptions { software, ..PackageOptions::default() };
    let mut files = [session(), InputFile::new("historical-session.chargy", vec![0xff])];
    files[0].name = "private/historical-session.chargy".into();
    let package = create_package(&files, &options).unwrap();
    let opened = open(&package).unwrap();
    assert!(opened.files.iter().all(|file| file.name == "historical-session.chargy"));
    assert_eq!((&opened.files[0].data, &opened.files[1].data), (&files[0].data, &files[1].data));
    assert_eq!(opened.software, options.software);
    assert!(reproduce_package(&package, &unsigned(), &ReplayPolicy::default()).unwrap().record().is_reproduced());
    assert_eq!(create_package(&opened.files, &options).unwrap(), package);
    files.swap(0, 1);
    assert_ne!(create_package(&files, &options).unwrap(), package);
    assert!(create_package(&[], &options).is_err());
}

#[test]
fn archives_stay_what_they_were() {
    let zip = InputFile::new("original.zip", fixture("chargeIT/chargeIT-Testdata-02.zip"));
    let package = create_package(std::slice::from_ref(&zip), &PackageOptions::default()).unwrap();
    let opened = open(&package).unwrap();
    assert_eq!(opened.files[0].data, zip.data);
    assert_eq!(opened.report.as_json()["sessions"][0]["dimensions"]["signature"], "valid");
    assert_eq!(opened.report.as_json()["createdAt"], Value::Null);
    assert!(reproduce_package(&package, &unsigned(), &ReplayPolicy::default()).unwrap().record().is_reproduced());
    // A package is no archive whose records could be imported without its rules.
    for name in ["package.vep", "renamed.zip"] {
        let report = create_report(&[InputFile::new(name, package.clone())], &ReportOptions::default()).unwrap();
        assert_eq!(report.report().as_json()["sessions"], json!([]), "{name}");
    }
}

#[test]
fn a_package_names_its_application() {
    let package = create_package(&[session()], &identified()).unwrap();
    let opened = open(&package).unwrap();
    assert!(opened.manifest.str_at("@context").unwrap().ends_with("/v2"));
    let last = opened.manifest.items("artifacts").last().unwrap();
    assert_eq!((&last["role"], &last["path"]), (&json!("applicationIdentity"), &json!(IDENTITY)));
    let identity = opened.application.unwrap();
    let names = |list: &str, name: &str| identity.as_json().items(list).map(|item| item[name].clone()).collect::<Vec<_>>();
    assert_eq!(json!(names("components", "name")), json!(["@open-charging-cloud/chargy-gui", "@open-charging-cloud/wwcp-poi", CORE]));
    assert_eq!(json!(names("artifacts", "path")), json!(["app-bundle.js", "index.html"]));
    assert_eq!(identity.as_json()["components"][2]["version"], crate::VERSION);
    assert_eq!(identity.as_json()["runtime"], json!({ "kind": "browser", "description": null }));
    let again = PackageOptions { application: Some(identity.as_json().clone()), ..PackageOptions::default() };
    assert_eq!(create_package(&opened.files, &again).unwrap(), package);

    let plain = create_package(&[session()], &PackageOptions::default()).unwrap();
    let opened = open(&plain).unwrap();
    assert!(opened.manifest.str_at("@context").unwrap().ends_with("/v1") && opened.application.is_none());
    assert!(!archive::decode(&plain).unwrap().contains_key(IDENTITY));
}

#[test]
fn the_version_of_a_manifest_follows_from_its_parts() {
    let plain = create_package(&[session()], &PackageOptions::default()).unwrap();
    let identified = create_package(&[session()], &identified()).unwrap();
    for (package, own) in [(&plain, 1), (&identified, 2)] {
        for version in 1..=3 {
            let changed = rewrite(package, |_, manifest| {
                let context = manifest.str_at("@context").unwrap();
                manifest["@context"] = format!("{}{version}", &context[..context.len() - 1]).into();
            });
            assert_eq!(open(&changed).is_ok(), version == own, "{version} instead of {own}");
        }
    }
    let identity = archive::decode(&identified).unwrap()[IDENTITY].clone();
    let added = rewrite(&plain, |entries, _| _ = entries.insert(IDENTITY.into(), identity.clone()));
    let removed = rewrite(&identified, |entries, _| _ = entries.remove(IDENTITY));
    let unlisted = rewrite(&identified, |entries, manifest| {
        entries.remove(IDENTITY);
        manifest["artifacts"].as_array_mut().unwrap().pop();
    });
    for package in [added, removed, unlisted] {
        assert!(open(&package).is_err());
    }
}

#[test]
fn an_identity_is_checked_when_a_package_is_opened() {
    let package = create_package(&[session()], &identified()).unwrap();
    let valid = open(&package).unwrap().application.unwrap();
    let replaced = |bytes: Vec<u8>| open(&rewrite(&package, |entries, _| _ = entries.insert(IDENTITY.into(), bytes.clone())));
    assert_eq!(replaced(valid.to_bytes()).unwrap().application.as_ref(), Some(&valid));

    type Change = fn(&mut Value);
    let changes: [(&str, Change); 9] = [
        ("other version", |identity| identity["components"] = json!([{ "name": CORE, "version": "0.0.1" }])),
        ("no implementation", |identity| _ = identity["components"].as_array_mut().unwrap().pop()),
        ("order of components", |identity| identity["components"].as_array_mut().unwrap().reverse()),
        ("order of files", |identity| identity["artifacts"].as_array_mut().unwrap().reverse()),
        ("upper case digest", |identity| identity["artifacts"][0]["sha256"] = "AB".repeat(32).into()),
        ("path", |identity| identity["artifacts"][0]["path"] = "../bundle.js".into()),
        ("context", |identity| identity["@context"] = "https://example.org/other".into()),
        ("missing member", |identity| identity["runtime"] = json!({ "kind": "browser" })),
        ("unknown member", |identity| identity["extra"] = true.into()),
    ];
    for (name, change) in changes {
        let mut identity = valid.as_json().clone();
        change(&mut identity);
        assert!(replaced(canonical(&identity).into_bytes()).is_err(), "{name}");
    }
    let text = String::from_utf8(valid.to_bytes()).unwrap();
    assert!(text.contains("\"origin\":\"https:"));
    for (name, text) in [("spaces", text.replace("\"origin\":", "\"origin\": ")), ("duplicate key", text.replacen('{', "{\"origin\":null,", 1))] {
        assert!(replaced(text.into_bytes()).is_err(), "{name}");
    }
    assert!(replaced(vec![0xff]).is_err());
}

#[test]
fn what_an_application_may_state() {
    let core = identity::Software::this();
    let valid = |change: &dyn Fn(&mut Value)| {
        let mut input = application();
        change(&mut input);
        ApplicationIdentity::new(&input, &core).is_ok()
    };
    assert!(valid(&|_| {}));
    assert!(valid(&|input| input["components"] = json!([{ "name": CORE, "version": crate::VERSION }])));
    let twice = json!([{ "name": "a", "version": "1" }, { "name": "a", "version": "2" }]);
    assert!(!valid(&|input| input["components"] = twice.clone()));
    for (name, value) in [("origin", json!("")), ("signature", json!("trust me")), ("runtime", Value::Null)] {
        assert!(!valid(&|input| input[name] = value.clone()), "{name}");
    }
    // Lengths count UTF-16 code units.
    for (name, expected) in [("Chargy \u{1F50C}", true), ("Prüfstelle Köln", true), (&"\u{1F50C}".repeat(128), true),
                             (&"\u{1F50C}".repeat(129), false), ("a\u{7}", false), ("", false), ("a ", false)] {
        assert_eq!(valid(&|input| input["application"]["name"] = name.into()), expected, "{name:?}");
    }
    for (path, expected) in [("dist/chargy.js", true), ("my app/a.js", true), ("dist/", false), (" a.js", false), ("a.js ", false),
                             ("dist//a.js", false), ("dist/../a.js", false), ("./a.js", false), ("https://cdn/x.js", false), ("", false)] {
        assert_eq!(application_artifact(path, b"").is_ok(), expected, "{path:?}");
    }
    // It is checked before anything is verified.
    let options = PackageOptions { application: Some(json!({ "application": { "name": "", "version": "1" } })), ..PackageOptions::default() };
    assert!(create_package(&[session()], &options).is_err());
}

#[test]
fn one_digest_for_all_files_of_a_build() {
    let index = application_artifact("assets/index.js", b"example web bundle").unwrap();
    let html = application_artifact("index.html", b"<!doctype html>").unwrap();
    let digest = |files: Value, algorithm| build_digest(&files, algorithm);
    let bytes = format!("[{},{}]", canonical(&index), canonical(&html));
    assert!(bytes.starts_with("[{\"bytes\":18,\"path\":\"assets/index.js\",\"sha256\":\""));
    for algorithm in [Digest::Sha256, Digest::Sha384, Digest::Sha512] {
        let expected = Some(format!("{}:{}", algorithm.as_str(), algorithm.hex(bytes.as_bytes())));
        assert_eq!(digest(json!([index, html]), algorithm).unwrap(), expected);
        assert_eq!(digest(json!([html, index]), algorithm).unwrap(), expected);
        assert_ne!(digest(json!([index]), algorithm).unwrap(), expected);
    }
    let mut upper_case = index.clone();
    upper_case["sha256"] = upper_case.str_at("sha256").unwrap().to_uppercase().into();
    assert!(digest(json!([index, index]), Digest::Sha512).is_err() && digest(json!([upper_case]), Digest::Sha512).is_err());
}

/// Another implementation names itself in its report and in the identity.
#[test]
fn packages_of_other_implementations() {
    let package = create_package(&[session()], &identified()).unwrap();
    let by = |reporter: Value, component: Value| {
        rewrite(&package, |entries, manifest| {
            let mut report = json::parse(std::str::from_utf8(&entries["reports/verification.json"]).unwrap()).unwrap();
            report["software"] = reporter.clone();
            let report = VerificationReport::parse(&report.to_string()).unwrap();
            entries.insert("reports/verification.mcbor".into(), report.to_mcbor().unwrap());
            entries.insert("reports/verification.json".into(), report.to_text().into_bytes());
            entries.insert("reports/decisions.json".into(), decision_log(&report).into_bytes());
            let mut identity = json::parse(std::str::from_utf8(&entries[IDENTITY]).unwrap()).unwrap();
            identity["components"][2] = component.clone();
            entries.insert(IDENTITY.into(), canonical(&identity).into_bytes());
            manifest["software"] = reporter.clone();
        })
    };
    let dotnet = json!({ "name": "ChargyCore.NET", "version": "0.24.1" });
    let opened = open(&by(dotnet.clone(), dotnet.clone())).unwrap();
    assert_eq!(opened.application.unwrap().as_json()["components"][2], dotnet);
    assert_eq!(opened.report.software(), ("ChargyCore.NET", "0.24.1"));
    assert!(open(&by(dotnet.clone(), json!({ "name": "ChargyCore.NET", "version": "0.0.1" }))).is_err());
    assert!(open(&by(dotnet, json!({ "name": CORE, "version": crate::VERSION }))).is_err());
    let mut unknown = open(&package).unwrap().report.as_json().clone();
    unknown["software"]["name"] = "Other".into();
    assert!(VerificationReport::parse(&unknown.to_string()).is_err());

    // The findings of an older version are the same, but not its report.
    let older = json!({ "name": CORE, "version": "0.0.1" });
    let replay = reproduce_package(&by(older.clone(), older), &unsigned(), &ReplayPolicy::default()).unwrap();
    let record = replay.record();
    assert_eq!((record.is_reproduced(), record.report_matches(), record.policy_matches(), record.findings_match()), (false, false, true, true));
    assert_eq!((&replay.differences[..], replay.is_truncated), (&["/software/version".to_string()][..], false));
}

/// The report was signed before the package was made.
#[test]
fn a_report_signature_belongs_to_this_report() {
    let options = PackageOptions { report_key: Some(key(5)), ..PackageOptions::default() };
    let package = create_package(&[session()], &options).unwrap();
    let trust = PackageTrust { report_key: Some(public(5)), ..unsigned() };
    let opened = open_package(&package, &trust).unwrap();
    assert!(opened.is_report_signed && opened.manifest_signature == ManifestSignature::Unsigned);
    let dated = PackageOptions { report: ReportOptions { created_at: Some(year(2026)), ..ReportOptions::default() }, ..options };
    let foreign = archive::decode(&create_package(&[session()], &dated).unwrap()).unwrap()["reports/verification.cose"].clone();
    let changed = rewrite(&package, |entries, _| _ = entries.insert("reports/verification.cose".into(), foreign.clone()));
    assert!(open_package(&changed, &trust).unwrap_err().to_string().starts_with("Invalid signature for"));
}
