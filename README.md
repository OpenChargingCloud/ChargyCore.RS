# ChargyCore.RS

Verifies the charge transparency records of electric vehicle charging: the
signed meter values a driver receives, in the formats of all common charging
stations. This is the Rust port of
[ChargyCore.TS](https://github.com/OpenChargingCloud/ChargyCore.TS).

```rust
use chargy_core::{Chargy, InputFile, Outcome};

let chargy = Chargy::new(["en"]);
if let Outcome::Record(record) = chargy.verify(&[InputFile::new("record.xml", bytes)]) {
    for session in record.sessions() {
        println!("{}: {}", session.id(), session.status());
    }
}
```

## License

AGPL-3.0-only
