#![no_main]

use libminuki::{inspect, inspect_document};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let r1 = inspect(s);
        let r2 = inspect_document(s);
        assert!(r1.rounds <= 8);
        assert!(r2.rounds <= 8);
    }
});
