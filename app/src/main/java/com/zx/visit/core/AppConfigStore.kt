package com.zx.visit.core

import android.content.Context
import java.security.MessageDigest

data class LiveAppConfig(
    val channelUrl: String,
    val channelHandle: String,
    val maxVisits: Int,
    val defaultDelay: Float,
    val defaultConcurrency: Int,
    val maintenance: Boolean,
    val maintenanceMsg: String,
    val notice: String
)

object AppConfigStore {
    private const val PREF_NAME = "zx_vip_direct_v4"

    fun load(context: Context): LiveAppConfig {
        val p = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
        val nativeCh = NativeShield.resolveChannel()
        return LiveAppConfig(
            channelUrl = p.getString("channel_url", nativeCh).orEmpty().ifBlank { nativeCh },
            channelHandle = p.getString("channel_handle", "@jihad_x_leaker").orEmpty().ifBlank { "@jihad_x_leaker" },
            maxVisits = p.getInt("max_visits", 100000).coerceIn(1000, 100000),
            defaultDelay = p.getFloat("default_delay", 0.35f).coerceIn(0.05f, 3.0f),
            defaultConcurrency = p.getInt("default_concurrency", 120).coerceIn(10, 300),
            maintenance = p.getBoolean("maintenance", false),
            maintenanceMsg = p.getString("maintenance_msg", "Maintenance active.").orEmpty(),
            notice = p.getString("notice", "").orEmpty()
        )
    }

    fun saveSettings(
        context: Context,
        channelUrl: String,
        channelHandle: String,
        maxVisits: Int,
        defaultDelay: Float,
        defaultConcurrency: Int,
        maintenance: Boolean,
        maintenanceMsg: String,
        notice: String
    ) {
        val p = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
        p.edit()
            .putString("channel_url", channelUrl.ifBlank { NativeShield.resolveChannel() })
            .putString("channel_handle", channelHandle.ifBlank { "@jihad_x_leaker" })
            .putInt("max_visits", maxVisits.coerceIn(1000, 100000))
            .putFloat("default_delay", defaultDelay.coerceIn(0.05f, 3.0f))
            .putInt("default_concurrency", defaultConcurrency.coerceIn(10, 300))
            .putBoolean("maintenance", maintenance)
            .putString("maintenance_msg", maintenanceMsg)
            .putString("notice", notice)
            .apply()
    }

    fun verifyAdminPassword(context: Context, supplied: String): Boolean {
        val p = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
        val customHash = p.getString("custom_admin_hash", "").orEmpty()
        if (customHash.length == 64) {
            return sha256Hex(supplied).equals(customHash, ignoreCase = true)
        }
        return NativeShield.verifyAdminPassword(supplied)
    }

    fun updateAdminPassword(context: Context, newPass: String) {
        val p = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
        p.edit().putString("custom_admin_hash", sha256Hex(newPass)).apply()
    }

    fun addRecentUid(context: Context, uid: String) {
        if (uid.length < 5) return
        val p = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
        val prev = p.getString("recent_uids", "").orEmpty()
            .split(",")
            .map { it.trim() }
            .filter { it.isNotEmpty() && it != uid }
        val updated = (listOf(uid) + prev).take(5).joinToString(",")
        p.edit().putString("recent_uids", updated).apply()
    }

    fun getRecentUids(context: Context): List<String> {
        val p = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
        return p.getString("recent_uids", "").orEmpty()
            .split(",")
            .map { it.trim() }
            .filter { it.length >= 5 }
    }

    private fun sha256Hex(input: String): String {
        val bytes = MessageDigest.getInstance("SHA-256").digest(input.toByteArray(Charsets.UTF_8))
        val sb = StringBuilder(bytes.size * 2)
        for (b in bytes) {
            sb.append(String.format("%02x", b.toInt() and 0xFF))
        }
        return sb.toString()
    }
}
