#![no_main]

use core_crypto::network::validate_relay_url;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(raw) = std::str::from_utf8(data) {
        if let Ok(validated) = validate_relay_url(raw) {
            assert!(validated.starts_with("https://"));
        }
    }
});
