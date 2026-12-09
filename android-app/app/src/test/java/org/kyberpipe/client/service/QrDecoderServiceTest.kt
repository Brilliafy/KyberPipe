package org.kyberpipe.client.service

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class QrDecoderServiceTest {

    @Test
    fun frameGeometryValidationRejectsMalformedAndOversizedBuffers() {
        assertTrue(QrDecoderService.isValidFrameGeometry(640, 480, 640, 640 * 480))
        assertTrue(QrDecoderService.isValidFrameGeometry(640, 480, 768, 768 * 480))

        // Zero/negative dimensions
        assertFalse(QrDecoderService.isValidFrameGeometry(0, 480, 640, 640 * 480))
        assertFalse(QrDecoderService.isValidFrameGeometry(640, -1, 640, 640 * 480))
        // Stride smaller than width
        assertFalse(QrDecoderService.isValidFrameGeometry(640, 480, 320, 640 * 480))
        // Buffer smaller than stride * height
        assertFalse(QrDecoderService.isValidFrameGeometry(640, 480, 640, 640 * 480 - 1))
        // Exceeds dimension / buffer caps
        assertFalse(QrDecoderService.isValidFrameGeometry(9000, 100, 9000, 9000 * 100))
        assertFalse(QrDecoderService.isValidFrameGeometry(100, 100, 100, QrDecoderService.MAX_BUFFER_BYTES + 1))
    }
}
