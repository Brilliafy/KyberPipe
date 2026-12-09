package org.kyberpipe.client.service

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.Bundle
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Message
import android.os.Messenger
import android.os.SharedMemory
import android.system.OsConstants
import android.util.Log
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit

/**
 * Client bridge to [QrDecoderService] running in `android:isolatedProcess="true"`.
 * Transfers raw Y-plane bytes over a read-only [SharedMemory] fd rather than
 * allocating large Binder parcels or loading untrusted image frames into the
 * main app's address space.
 */
object QrIsolatedDecoder {
    private const val TAG = "QrIsolatedDecoder"
    private const val DECODE_TIMEOUT_MS = 2500L

    fun decode(
        context: Context,
        yBytes: ByteArray,
        width: Int,
        height: Int,
        stride: Int,
        rotation: Int
    ): String? {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            Log.e(TAG, "Refusing to block main thread for isolated QR decode")
            return null
        }
        if (!QrDecoderService.isValidFrameGeometry(width, height, stride, yBytes.size)) {
            return null
        }

        val appContext = context.applicationContext
        val future = CompletableFuture<String?>()
        var shm: SharedMemory? = null
        var bound = false

        val replyHandler = object : Handler(Looper.getMainLooper()) {
            override fun handleMessage(msg: Message) {
                if (msg.what == QrDecoderService.MSG_DECODE_QR_RESULT) {
                    future.complete(msg.data.getString(QrDecoderService.KEY_RESULT))
                }
            }
        }
        val replyMessenger = Messenger(replyHandler)

        val connection = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
                if (service == null) {
                    future.complete(null)
                    return
                }
                try {
                    val created = SharedMemory.create("kyber_qr_frame", yBytes.size)
                    shm = created
                    val rw = created.mapReadWrite()
                    try {
                        rw.put(yBytes)
                    } finally {
                        SharedMemory.unmap(rw)
                    }
                    created.setProtect(OsConstants.PROT_READ)

                    val msg = Message.obtain(null, QrDecoderService.MSG_DECODE_QR).apply {
                        replyTo = replyMessenger
                        data = Bundle().apply {
                            putParcelable(QrDecoderService.KEY_SHM, created)
                            putInt(QrDecoderService.KEY_WIDTH, width)
                            putInt(QrDecoderService.KEY_HEIGHT, height)
                            putInt(QrDecoderService.KEY_STRIDE, stride)
                            putInt(QrDecoderService.KEY_ROTATION, rotation)
                        }
                    }
                    Messenger(service).send(msg)
                } catch (t: Throwable) {
                    Log.e(TAG, "Failed to dispatch QR frame to isolated decoder: ${t.message}")
                    future.complete(null)
                }
            }

            override fun onServiceDisconnected(name: ComponentName?) {
                future.complete(null)
            }

            override fun onBindingDied(name: ComponentName?) {
                future.complete(null)
            }

            override fun onNullBinding(name: ComponentName?) {
                future.complete(null)
            }
        }

        return try {
            val intent = Intent(appContext, QrDecoderService::class.java)
            bound = appContext.bindService(intent, connection, Context.BIND_AUTO_CREATE)
            if (!bound) {
                Log.w(TAG, "Unable to bind isolated QrDecoderService")
                null
            } else {
                future.get(DECODE_TIMEOUT_MS, TimeUnit.MILLISECONDS)
            }
        } catch (t: Throwable) {
            Log.e(TAG, "Isolated QR decode timed out or failed: ${t.message}")
            null
        } finally {
            try {
                shm?.close()
            } catch (_: Throwable) {
            }
            if (bound) {
                try {
                    appContext.unbindService(connection)
                } catch (_: Throwable) {
                }
            }
        }
    }
}
