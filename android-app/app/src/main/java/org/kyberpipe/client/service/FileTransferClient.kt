package org.kyberpipe.client.service

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import android.util.Base64
import android.util.Log
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.InputStream
import java.security.MessageDigest
import java.util.UUID

object FileTransferClient {
    private const val TAG = "FileTransferClient"
    const val STREAM_FILE: UByte = 8u
    private const val CHUNK_SIZE = 64 * 1024 // 64 KiB chunks

    data class TransferResult(
        val success: Boolean,
        val fileName: String,
        val bytesTransferred: Long,
        val error: String? = null
    )

    suspend fun sendFile(
        context: Context,
        uri: Uri,
        peerId: String,
        onProgress: (bytesSent: Long, totalBytes: Long) -> Unit = { _, _ -> }
    ): TransferResult = withContext(Dispatchers.IO) {
        try {
            if (peerId.isEmpty()) {
                return@withContext TransferResult(false, "", 0, "Device not paired")
            }
            if (!uri.scheme.equals("content", ignoreCase = true) ||
                uri.authority?.startsWith(context.packageName) == true
            ) {
                return@withContext TransferResult(false, "", 0, "Rejected unsafe URI scheme or internal authority")
            }
            val settings = org.kyberpipe.client.utils.SettingsManager(context)
            val targetEndpointId = settings.pairedEndpointId
            if (targetEndpointId.isEmpty()) {
                return@withContext TransferResult(false, "", 0, "No paired peer EndpointId")
            }

            var fileName = "file_${System.currentTimeMillis()}"
            var fileSize = 0L

            context.contentResolver.query(uri, null, null, null, null)?.use { cursor ->
                val nameIndex = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                val sizeIndex = cursor.getColumnIndex(OpenableColumns.SIZE)
                if (cursor.moveToFirst()) {
                    if (nameIndex != -1) fileName = cursor.getString(nameIndex) ?: fileName
                    if (sizeIndex != -1) fileSize = cursor.getLong(sizeIndex)
                }
            }

            // Stream pass 1: compute SHA-256 and exact byte length without buffering the file in RAM.
            val maxTransferBytes = 1024L * 1024L * 1024L
            val digest = MessageDigest.getInstance("SHA-256")
            var computedSize = 0L
            val hashStream: InputStream = context.contentResolver.openInputStream(uri)
                ?: return@withContext TransferResult(false, fileName, 0, "Could not open file stream")
            hashStream.use { stream ->
                val buf = ByteArray(CHUNK_SIZE)
                while (true) {
                    val read = stream.read(buf)
                    if (read <= 0) break
                    computedSize += read
                    if (computedSize > maxTransferBytes) {
                        return@withContext TransferResult(false, fileName, 0, "File exceeds 1 GiB limit")
                    }
                    digest.update(buf, 0, read)
                }
            }
            fileSize = computedSize
            val sha256Hex = digest.digest().joinToString("") { "%02x".format(it) }

            val totalChunks = ((fileSize + CHUNK_SIZE - 1) / CHUNK_SIZE).coerceAtLeast(1L).toInt()
            val transferId = UUID.randomUUID().toString()

            var sentBytes = 0L
            val dataStream: InputStream = context.contentResolver.openInputStream(uri)
                ?: return@withContext TransferResult(false, fileName, 0, "Could not reopen file stream")

            dataStream.use { stream ->
                val chunkBuf = ByteArray(CHUNK_SIZE)
                for (chunkIndex in 0 until totalChunks) {
                    var filled = 0
                    while (filled < CHUNK_SIZE) {
                        val read = stream.read(chunkBuf, filled, CHUNK_SIZE - filled)
                        if (read <= 0) break
                        filled += read
                    }
                    if (filled == 0 && fileSize > 0L) {
                        return@withContext TransferResult(false, fileName, sentBytes, "Unexpected EOF while streaming file")
                    }
                    val chunkB64 = Base64.encodeToString(chunkBuf, 0, filled, Base64.NO_WRAP)

                    val chunkPayload = JSONObject().apply {
                        put("action", "chunk")
                        put("transfer_id", transferId)
                        put("file_name", fileName)
                        put("file_size", fileSize)
                        put("chunk_index", chunkIndex)
                        put("total_chunks", totalChunks)
                        put("data_b64", chunkB64)
                        put("sha256", sha256Hex)
                    }

                    val tlv = uniffi.core_crypto.ratchetEncryptMessageBinary(peerId, chunkPayload.toString().toByteArray())
                    val tlvB64 = Base64.encodeToString(tlv, Base64.NO_WRAP)

                    val wireBody = JSONObject().apply {
                        put("encrypted_ratchet", JSONObject().put("tlv_b64", tlvB64))
                    }.toString()

                    val responseStr = KyberPipePollEngine.withPeerRoundTrip {
                        org.kyberpipe.client.PairingManager.sendOrRelayToPeer(
                            context = context,
                            targetEndpointId = targetEndpointId,
                            streamType = STREAM_FILE,
                            bodyJson = wireBody,
                        )
                    }
                    val respJson = JSONObject(responseStr)
                    if (respJson.optString("status") == "error") {
                        val reason = respJson.optString("reason", "Unknown error")
                        Log.e(TAG, "Chunk transfer failed: $reason")
                        return@withContext TransferResult(false, fileName, sentBytes, reason)
                    }

                    sentBytes += filled
                    onProgress(sentBytes, fileSize)
                }
            }

            Log.i(TAG, "File transfer completed successfully: $fileName ($sentBytes bytes)")
            TransferResult(true, fileName, sentBytes)
        } catch (e: Exception) {
            Log.e(TAG, "File transfer failed with exception", e)
            TransferResult(false, "", 0, e.message ?: "Transfer exception")
        }
    }
}
