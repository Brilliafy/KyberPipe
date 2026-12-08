package org.kyberpipe.client.utils

import android.content.Context
import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import org.kyberpipe.client.components.AndroidNotificationRecord
import java.io.File
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

class NotificationStore(private val context: Context) {
    private val file = File(context.filesDir, "notifications.json")

    private fun getOrCreateKey(): ByteArray {
        val settings = SettingsManager(context)
        val existingHex = settings.notificationStoreKey.trim()
        if (existingHex.length == 64 && existingHex.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) {
            return existingHex.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        }
        val key = ByteArray(32)
        SecureRandom().nextBytes(key)
        settings.notificationStoreKey = key.joinToString("") { "%02x".format(it) }
        return key
    }

    private fun decryptPayload(raw: String): String {
        val trimmed = raw.trim()
        if (trimmed.startsWith("[")) {
            // Legacy plaintext array — parse once; caller can re-encrypt on next save.
            return trimmed
        }
        val envelope = JSONObject(trimmed)
        val iv = Base64.decode(envelope.getString("iv"), Base64.NO_WRAP)
        val ct = Base64.decode(envelope.getString("ct"), Base64.NO_WRAP)
        val keyBytes = getOrCreateKey()
        return try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(keyBytes, "AES"), GCMParameterSpec(128, iv))
            String(cipher.doFinal(ct), Charsets.UTF_8)
        } finally {
            keyBytes.fill(0)
        }
    }

    private fun encryptPayload(plaintext: String): String {
        val keyBytes = getOrCreateKey()
        val iv = ByteArray(12)
        SecureRandom().nextBytes(iv)
        return try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(keyBytes, "AES"), GCMParameterSpec(128, iv))
            val ct = cipher.doFinal(plaintext.toByteArray(Charsets.UTF_8))
            JSONObject().apply {
                put("v", 1)
                put("iv", Base64.encodeToString(iv, Base64.NO_WRAP))
                put("ct", Base64.encodeToString(ct, Base64.NO_WRAP))
            }.toString()
        } finally {
            keyBytes.fill(0)
        }
    }

    fun loadNotifications(): MutableList<AndroidNotificationRecord> {
        val list = mutableListOf<AndroidNotificationRecord>()
        if (!file.exists()) return list
        try {
            val raw = file.readText()
            val wasPlaintext = raw.trimStart().startsWith("[")
            val jsonStr = decryptPayload(raw)
            val array = JSONArray(jsonStr)
            for (i in 0 until array.length()) {
                val obj = array.getJSONObject(i)
                list.add(
                    AndroidNotificationRecord(
                        id = obj.getString("id"),
                        title = obj.getString("title"),
                        text = obj.getString("text"),
                        appPackage = obj.getString("appPackage"),
                        timestamp = obj.getLong("timestamp"),
                        type = obj.getString("type"),
                        isDismissed = obj.optBoolean("isDismissed", false),
                        updatedAt = obj.optLong("updatedAt", obj.getLong("timestamp"))
                    )
                )
            }
            if (wasPlaintext) {
                saveNotifications(list)
            }
        } catch (e: Exception) {
            e.printStackTrace()
        }
        return list
    }

    fun saveNotifications(list: List<AndroidNotificationRecord>) {
        try {
            val array = JSONArray()
            for (item in list) {
                val obj = JSONObject().apply {
                    put("id", item.id)
                    put("title", item.title)
                    put("text", item.text)
                    put("appPackage", item.appPackage)
                    put("timestamp", item.timestamp)
                    put("type", item.type)
                    put("isDismissed", item.isDismissed)
                    put("updatedAt", item.updatedAt)
                }
                array.put(obj)
            }
            file.writeText(encryptPayload(array.toString()))
        } catch (e: Exception) {
            e.printStackTrace()
        }
    }

    fun purgeOldRecords(purgeDays: Int, list: MutableList<AndroidNotificationRecord>) {
        if (purgeDays <= 0) return
        val cutoffTime = System.currentTimeMillis() - (purgeDays * 24L * 3600L * 1000L)
        val iterator = list.iterator()
        var changed = false
        while (iterator.hasNext()) {
            val item = iterator.next()
            if (item.timestamp < cutoffTime) {
                iterator.remove()
                changed = true
            }
        }
        if (changed) {
            saveNotifications(list)
        }
    }

    fun mergeSync(localList: MutableList<AndroidNotificationRecord>, remoteList: List<AndroidNotificationRecord>): Boolean {
        var changed = false
        val localMap = localList.associateBy { it.id }.toMutableMap()
        
        for (remoteItem in remoteList) {
            val localItem = localMap[remoteItem.id]
            if (localItem == null) {
                localMap[remoteItem.id] = remoteItem
                changed = true
            } else {
                if (remoteItem.updatedAt > localItem.updatedAt) {
                    localMap[remoteItem.id] = remoteItem
                    changed = true
                }
            }
        }
        
        if (changed) {
            localList.clear()
            localList.addAll(localMap.values.sortedByDescending { it.timestamp })
            saveNotifications(localList)
        }
        return changed
    }
}
