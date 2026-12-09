#![no_main]

use core_crypto::crypto::unpad_payload;
use core_crypto::qr_scanner::decode_qr_luma;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = unpad_payload(data);

    if data.len() >= 4 {
        let w = (u16::from_le_bytes([data[0], data[1]]) as usize % 128).max(1);
        let h = (u16::from_le_bytes([data[2], data[3]]) as usize % 128).max(1);
        let _ = decode_qr_luma(&data[4..], w, h);
    }
});
