# ChargyCore for Rust

<!-- Only pushes: the macOS run that ci.yml starts is cancelled when no runner is free, which would read as failing. -->
[![CI](https://github.com/OpenChargingCloud/ChargyCore.RS/actions/workflows/ci.yml/badge.svg?event=push)](https://github.com/OpenChargingCloud/ChargyCore.RS/actions/workflows/ci.yml?query=event%3Apush)
[![Nightly](https://github.com/OpenChargingCloud/ChargyCore.RS/actions/workflows/nightly.yml/badge.svg)](https://github.com/OpenChargingCloud/ChargyCore.RS/actions/workflows/nightly.yml)

Verifies the charge transparency records of electric vehicle charging: the
signed meter values that a driver receives with an invoice, as required by the
German calibration law ("Eichrecht").

This is the Rust port of
[ChargyCore.TS](https://github.com/OpenChargingCloud/ChargyCore.TS), next to
[ChargyCore.NET](https://github.com/OpenChargingCloud/ChargyCore.NET). The
[conformance tests](https://github.com/OpenChargingCloud/ChargyConformanceTests)
check that all three come to the same result.

```rust
use chargy_core::{Chargy, InputFile, Outcome};

let chargy = Chargy::new(["en"]);
let file = InputFile::new("record.xml", std::fs::read("record.xml")?);
match chargy.verify(&[file]) {
    Outcome::Record(record) => {
        for session in record.sessions() {
            println!("{}: {}", session.id(), session.status());
        }
    }
    Outcome::Failed(reason) => println!("{}", reason.status),
    _ => println!("no charge transparency record"),
}
```

`verify` finds out by itself what the files are. A separate public key is just
another file. A `Chargy` has no mutable state, threads can share it.

## What it reads

- **Meters and charging stations:** Alfen, BSM, chargeIT, ChargePoint, EDL40 and
  ISA-EDL40 (SML), EMH, GDF, Mennekes, OCMF 1.0 to 1.4, PCDF
- **Containers:** S.A.F.E. XML, PTB, OCPI, charge transparency records (`.chargy`),
  live links, ZIP, tar, gzip, bzip2, PDF/A-3 invoices, QR codes in pictures
- **Vehicles:** clock comparisons, measurements and confirmations of the vehicle,
  mCBOR with COSE signatures
- **Calibration certificates:** PTB DCC as XML and as mCBOR-DCC
- **Signatures:** ECDSA on the secp, NIST and Brainpool curves in use, Ed25519,
  Ed448, ML-DSA, and hybrids of ML-DSA with a classical algorithm

The module `audit` creates and repeats verification reports, evidence packages,
time stamps (also RFC 3161), endorsements and long-term verifications.

## What a result means

A valid signature says that the values are those the owner of the key signed. It
does not say who that is. For this, give the library a `MeterKeyPolicy` with
keys from a source you trust. The library never trusts a key because it comes
with a record.

A `.chargy` record states the original signed data and, next to them, what an
application shows. Once a signature is valid, the value, time, unit, scale, OBIS
code, status, counters and meter that are shown must be the signed ones, without
anything cut off. Otherwise the reading is an `InvalidMeasurement` and the
session is not valid. Names, the EVSE, tariffs, begin and end of the session and,
for most formats, who authorized it are not compared with the signed data. Of the
status, Mennekes meters sign the lowest byte only.

The library does not use the network. A record that is only a link becomes
`Outcome::Url`, and the application decides whether to load it.

## What differs from ChargyCore.TS

This library follows ChargyCore.TS up to commit `8308651`, after 0.28.0. Its texts
in `data/i18n.json` are the ones of ChargyCore.TS.

- There is no evidence from WWCP points of interest (`wwcp-poi/v1`), because that
  library does not exist for Rust. A policy that needs it is refused. The trait
  `meter_keys::EvidenceVerifier` is the place for it.
- Ed25519ctx, Ed25519ph and Ed448ph are not available. No meter format uses them.
- JSON messages can be neither signed nor verified. The document signatures of a
  record are supported.
- Some malformed input that makes ChargyCore.TS throw is a result here, for
  example a reading that is `Unvalidated`.
- ChargyCore.TS up to 0.27.0 refuses reports by ChargyCore.RS, because it does
  not know the name of this software yet.

## Features

| Feature | Default | |
|---|---|---|
| `pdf` | yes | opens records that are attached to PDF invoices |
| `qr-codes` | yes | reads records and keys from pictures |

Rust 1.89 or later. The library has no `unsafe` code of its own.

```sh
cargo test
```

## License

AGPL-3.0-only. The XML schemas in `src/dcc/schemas` are by the PTB and the W3C,
under the licences stated there.
