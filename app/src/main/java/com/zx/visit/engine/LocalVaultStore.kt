package com.zx.visit.engine

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

data class GuestAccount(
    val uid: String,
    val password: String,
    val region: String
)

data class CachedToken(
    val uid: String,
    val token: String,
    val region: String,
    val serverUrl: String,
    val updatedAt: Long
)

object LocalVaultStore {

    val SUPPORTED_REGIONS = listOf("BD", "IND", "SG", "ID", "PK", "BR", "TH", "VN", "ME")

    fun normalizeRegion(region: String?): String {
        val r = region?.trim()?.uppercase().orEmpty()
        if (r == "IN") return "IND"
        return if (r in SUPPORTED_REGIONS) r else "BD"
    }

    private fun accountFile(context: Context, region: String): File {
        val r = normalizeRegion(region).lowercase()
        return File(context.filesDir, "accounts_$r.txt")
    }

    private fun tokenFile(context: Context, region: String): File {
        val r = normalizeRegion(region).lowercase()
        return File(context.filesDir, "tokens_$r.json")
    }

    fun parseAccountLines(rawText: String, region: String): List<GuestAccount> {
        val reg = normalizeRegion(region)
        val out = ArrayList<GuestAccount>()
        val seen = HashSet<String>()
        rawText.lineSequence().forEach { rawLine ->
            val line = rawLine.trim().trimStart('﻿')
            if (line.isEmpty() || line.startsWith("#")) return@forEach
            val pair = splitLine(line)
            if (pair != null && pair.first.isNotEmpty() && pair.second.isNotEmpty() && seen.add(pair.first)) {
                out.add(GuestAccount(pair.first, pair.second, reg))
            }
        }
        return out
    }

    private fun splitLine(line: String): Pair<String, String>? {
        for (sep in charArrayOf(':', '|', ',')) {
            val idx = line.indexOf(sep)
            if (idx > 0 && idx < line.length - 1) {
                return Pair(line.substring(0, idx).trim(), line.substring(idx + 1).trim())
            }
        }
        val parts = line.split(Regex("\\s+"))
        if (parts.size >= 2) {
            return Pair(parts[0].trim(), parts[1].trim())
        }
        return null
    }

    fun loadRegionAccounts(context: Context, region: String): List<GuestAccount> {
        val f = accountFile(context, region)
        if (!f.exists()) return emptyList()
        return try {
            parseAccountLines(f.readText(Charsets.UTF_8), region)
        } catch (_: Exception) {
            emptyList()
        }
    }

    fun saveRegionAccounts(context: Context, region: String, incoming: List<GuestAccount>, replace: Boolean): Int {
        val reg = normalizeRegion(region)
        val existing = if (replace) emptyList() else loadRegionAccounts(context, reg)
        val merged = ArrayList<String>()
        val seen = HashSet<String>()
        for (acc in existing + incoming) {
            if (acc.uid.isNotEmpty() && acc.password.isNotEmpty() && seen.add(acc.uid)) {
                merged.add("${acc.uid}:${acc.password}")
            }
        }
        val f = accountFile(context, reg)
        f.writeText(if (merged.isEmpty()) "" else merged.joinToString("
") + "
", Charsets.UTF_8)
        return merged.size
    }

    fun parseImportedTokensJson(rawText: String, defaultRegion: String): List<CachedToken> {
        val trimmed = rawText.trim().trimStart('﻿')
        if (!trimmed.startsWith("[") && !trimmed.startsWith("{")) return emptyList()
        val arr = try {
            if (trimmed.startsWith("{")) {
                JSONObject(trimmed).optJSONArray("tokens") ?: return emptyList()
            } else {
                JSONArray(trimmed)
            }
        } catch (_: Exception) {
            return emptyList()
        }
        val regDefault = normalizeRegion(defaultRegion)
        val out = ArrayList<CachedToken>()
        val seen = HashSet<String>()
        for (i in 0 until arr.length()) {
            val item = arr.opt(i)
            var tok = ""
            var uid = ""
            var reg = regDefault
            var srv = ""
            var upd = System.currentTimeMillis() / 1000L
            if (item is String) {
                tok = item.trim()
            } else if (item is JSONObject) {
                tok = item.optString("token").ifBlank {
                    item.optString("jwt").ifBlank { item.optString("jwt_token") }
                }.trim()
                uid = item.optString("uid", "").trim()
                reg = normalizeRegion(item.optString("region", regDefault))
                srv = item.optString("server_url", "").trim()
                upd = item.optLong("updated_at", upd)
            }
            if (tok.isNotEmpty() && seen.add(tok) && ProtoCodec.isJwtValid(tok)) {
                val finalSrv = DirectOb56Engine.getServerUrl(reg, srv)
                out.add(CachedToken(uid, tok, reg, finalSrv, upd))
            }
        }
        return out
    }

    fun loadRegionTokens(context: Context, region: String): List<CachedToken> {
        val f = tokenFile(context, region)
        if (!f.exists()) return emptyList()
        return try {
            parseImportedTokensJson(f.readText(Charsets.UTF_8), region)
        } catch (_: Exception) {
            emptyList()
        }
    }

    fun saveRegionTokens(context: Context, region: String, tokens: List<CachedToken>, merge: Boolean = false): Int {
        val reg = normalizeRegion(region)
        val prev = if (merge) loadRegionTokens(context, reg) else emptyList()
        val byKey = LinkedHashMap<String, CachedToken>()
        for (t in prev + tokens) {
            if (t.token.isNotBlank() && ProtoCodec.isJwtValid(t.token)) {
                val k = t.uid.ifBlank { t.token }
                byKey[k] = t.copy(region = reg)
            }
        }
        val arr = JSONArray()
        for (t in byKey.values) {
            arr.put(
                JSONObject()
                    .put("uid", t.uid)
                    .put("token", t.token)
                    .put("region", t.region)
                    .put("server_url", t.serverUrl)
                    .put("updated_at", t.updatedAt)
            )
        }
        tokenFile(context, reg).writeText(arr.toString(), Charsets.UTF_8)
        return byKey.size
    }

    fun loadTokensForVisit(context: Context, preferredRegion: String): List<CachedToken> {
        val pref = preferredRegion.trim().uppercase()
        val norm = if (pref == "IN") "IND" else pref
        val out = ArrayList<CachedToken>()
        val seen = HashSet<String>()

        fun addList(list: List<CachedToken>) {
            for (t in list) {
                if (seen.add(t.token)) out.add(t)
            }
        }

        if (norm in SUPPORTED_REGIONS) {
            addList(loadRegionTokens(context, norm))
            if (norm != "IND") {
                for (r in SUPPORTED_REGIONS) {
                    if (r != norm && r != "IND") {
                        addList(loadRegionTokens(context, r))
                    }
                }
            }
            return out
        }

        for (r in SUPPORTED_REGIONS) {
            addList(loadRegionTokens(context, r))
        }
        return out
    }

    fun clearRegion(context: Context, region: String) {
        accountFile(context, region).delete()
        tokenFile(context, region).delete()
    }

    fun getRegionCounts(context: Context): Map<String, Pair<Int, Int>> {
        val map = LinkedHashMap<String, Pair<Int, Int>>()
        for (r in SUPPORTED_REGIONS) {
            val acc = loadRegionAccounts(context, r).size
            val tok = loadRegionTokens(context, r).size
            map[r] = Pair(acc, tok)
        }
        return map
    }
}
