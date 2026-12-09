package org.kyberpipe.client.service

import android.app.Service
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import android.os.Looper
import android.os.Message
import android.os.Messenger
import android.os.SharedMemory
import android.util.Log
import org.kyberpipe.client.QrNative

/**
 * Sandbox-isolated process (`android:isolatedProcess="true"`) dedicated to
 * running the native Rust/C++ (`rqrr` / JNI) QR decoder on untrusted camera
 * frames. Because this service runs in an isolated UID with zero permissions,
 * no keystore/filesystem access, and its own address space, a memory-safety bug
 * or panic inside native decoding crashes only this disposable worker process.
 */
class QrDecoderService : Service() {

    private var workerThread: HandlerThread? = null
    private var messenger: Messenger? = null

    override fun onCreate() {
        super.onCreate()
        val thread = HandlerThread("QrDecoderWorker").apply { start() }
        workerThread = thread
        messenger = Messenger(DecodeHandler(thread.looper))
    }

    override fun onBind(intent: Intent?): IBinder? {
        return messenger?.binder
    }

    override fun onDestroy() {
        workerThread?.quitSafely()
        workerThread = null
        messenger = null
        super.onDestroy()
    }

    private class DecodeHandler(looper: Looper) : Handler(looper) {
        override fun handleMessage(msg: Message) {
            if (msg.what != MSG_DECODE_QR) {
                super.handleMessage(msg)
                return
            }

            val replyTo = msg.replyTo
            val data = msg.data
            data.classLoader = SharedMemory::class.java.classLoader

            var shm: SharedMemory? = null
            val decoded: String? = try {
                @Suppress("DEPRECATION")
                shm = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    data.getParcelable(KEY_SHM, SharedMemory::class.java)
                } else {
                    data.getParcelable(KEY_SHM)
                }

                val width = data.getInt(KEY_WIDTH, -1)
                val height = data.getInt(KEY_HEIGHT, -1)
                val stride = data.getInt(KEY_STRIDE, -1)
                val rotation = data.getInt(KEY_ROTATION, 0)

                val mem = shm
                if (mem == null || !isValidFrameGeometry(width, height, stride, mem.size)) {
                    Log.w(TAG, "Rejected malformed QR frame geometry: ${width}x${height} stride=$stride size=${mem?.size}")
                    null
                } else {
                    val mapped = mem.mapReadOnly()
                    try {
                        val copy = ByteArray(mem.size)
                        mapped.get(copy)
                        QrNative.decodeQrCode(copy, width, height, stride, rotation)
                    } finally {
                        SharedMemory.unmap(mapped)
                    }
                }
            } catch (t: Throwable) {
                Log.e(TAG, "Isolated native QR decode failed: ${t.message}")
                null
            } finally {
                try {
                    shm?.close()
                } catch (_: Throwable) {
                }
            }

            if (replyTo != null) {
                val replyMsg = Message.obtain(null, MSG_DECODE_QR_RESULT).apply {
                    this.data = Bundle().apply {
                        putString(KEY_RESULT, decoded)
                    }
                }
                try {
                    replyTo.send(replyMsg)
                } catch (_: Throwable) {
                    // Caller disconnected or timed out.
                }
            }
        }
    }

    companion object {
        private const val TAG = "QrDecoderService"
        const val MSG_DECODE_QR = 1
        const val MSG_DECODE_QR_RESULT = 2

        const val KEY_SHM = "shm"
        const val KEY_WIDTH = "width"
        const val KEY_HEIGHT = "height"
        const val KEY_STRIDE = "stride"
        const val KEY_ROTATION = "rotation"
        const val KEY_RESULT = "result"

        const val MAX_DIMENSION = 8192
        const val MAX_STRIDE = 16384
        const val MAX_BUFFER_BYTES = 32 * 1024 * 1024

        internal fun isValidFrameGeometry(
            width: Int,
            height: Int,
            stride: Int,
            bufferSize: Int
        ): Boolean {
            if (width <= 0 || width > MAX_DIMENSION) return false
            if (height <= 0 || height > MAX_DIMENSION) return false
            if (stride < width || stride > MAX_STRIDE) return false
            val requiredBytes = stride.toLong() * height.toLong()
            if (bufferSize <= 0 || bufferSize > MAX_BUFFER_BYTES) return false
            return bufferSize.toLong() >= requiredBytes
        }
    }
}
