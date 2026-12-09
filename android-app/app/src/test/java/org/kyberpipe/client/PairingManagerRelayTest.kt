package org.kyberpipe.client

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PairingManagerRelayTest {

    @Test
    fun validRelayUrlAcceptsPublicHttpsAndRejectsLocalPrivateAndNonCanonical() {
        assertTrue(PairingManager.isValidRelayUrl(""))
        assertTrue(PairingManager.isValidRelayUrl("https://relay.example.org"))
        assertTrue(PairingManager.isValidRelayUrl("https://1.1.1.1:443"))

        assertFalse(PairingManager.isValidRelayUrl("http://relay.example.org"))
        assertFalse(PairingManager.isValidRelayUrl("https://user:pass@relay.example.org"))
        assertFalse(PairingManager.isValidRelayUrl("https://localhost:443"))
        assertFalse(PairingManager.isValidRelayUrl("https://metadata.google.internal:443"))
        assertFalse(PairingManager.isValidRelayUrl("https://secret.onion:443"))
        assertFalse(PairingManager.isValidRelayUrl("https://127.0.0.1:443"))
        assertFalse(PairingManager.isValidRelayUrl("https://192.168.1.10:443"))
        assertFalse(PairingManager.isValidRelayUrl("https://10.0.0.1:443"))
        assertFalse(PairingManager.isValidRelayUrl("https://172.16.0.1:443"))
        assertFalse(PairingManager.isValidRelayUrl("https://100.64.0.1:443"))
        assertFalse(PairingManager.isValidRelayUrl("https://127.1:443"))
        assertFalse(PairingManager.isValidRelayUrl("https://0177.0.0.1:443"))
        assertFalse(PairingManager.isValidRelayUrl("https://2130706433:443"))
        assertFalse(PairingManager.isValidRelayUrl("https://[64:ff9b::127.0.0.1]:443"))
        assertFalse(PairingManager.isValidRelayUrl("https://[2002:7f00:1::]:443"))
        assertFalse(PairingManager.isValidRelayUrl("https://[fe80::1]:443"))
    }
}
