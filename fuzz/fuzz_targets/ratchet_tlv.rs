#![no_main]

use core_crypto::crypto::RatchetEncryptedMessage;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(msg) = RatchetEncryptedMessage::from_binary(data) {
        let _ = msg.to_binary();
    }
});
