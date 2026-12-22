package com.zx.visit.engine

import android.util.Base64
import com.zx.visit.service.PlayerProfile
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

object ProtoCodec {

    private val JWT_REGEX = Regex("eyJ[A-Za-z0-9\\-_]+\\.[A-Za-z0-9\\-_]+\\.[A-Za-z0-9\\-_]+")

    fun encodeVarint(value: Long): ByteArray {
        val out = ByteArrayOutputStream()
        var n = value
        while (true) {
            val b = (n and 0x7FL).toInt()
            n = n ushr 7
            if (n != 0L) {
                out.write(b or 0x80)
            } else {
                out.write(b)
                break
            }
        }
        return out.toByteArray()
    }

    fun createField(fieldNum: Int, value: Any?): ByteArray {
        if (value == null) return ByteArray(0)
        val out = ByteArrayOutputStream()
        when (value) {
            is Boolean -> {
                out.write(encodeVarint(((fieldNum.toLong() shl 3) or 0L)))
                out.write(encodeVarint(if (value) 1L else 0L))
            }
            is Int -> {
                out.write(encodeVarint(((fieldNum.toLong() shl 3) or 0L)))
                out.write(encodeVarint(value.toLong()))
            }
            is Long -> {
                out.write(encodeVarint(((fieldNum.toLong() shl 3) or 0L)))
                out.write(encodeVarint(value))
            }
            is String -> {
                val bytes = value.toByteArray(Charsets.UTF_8)
                out.write(encodeVarint(((fieldNum.toLong() shl 3) or 2L)))
                out.write(encodeVarint(bytes.size.toLong()))
                out.write(bytes)
            }
            is ByteArray -> {
                out.write(encodeVarint(((fieldNum.toLong() shl 3) or 2L)))
                out.write(encodeVarint(value.size.toLong()))
                out.write(value)
            }
            is Map<*, *> -> {
                @Suppress("UNCHECKED_CAST")
                val nested = buildProto(value as Map<Int, Any>)
                out.write(encodeVarint(((fieldNum.toLong() shl 3) or 2L)))
                out.write(encodeVarint(nested.size.toLong()))
                out.write(nested)
            }
        }
        return out.toByteArray()
    }

    fun buildProto(fields: Map<Int, Any>): ByteArray {
        val out = ByteArrayOutputStream()
        for (k in fields.keys.sorted()) {
            out.write(createField(k, fields[k]))
        }
        return out.toByteArray()
    }

    fun readVarint(buf: ByteArray, startPos: Int): Pair<Long?, Int> {
        var pos = startPos
        var value = 0L
        var shift = 0
        val n = buf.size
        while (pos < n) {
            val b = buf[pos].toInt() and 0xFF
            pos++
            value = value or ((b and 0x7F).toLong() shl shift)
            if ((b and 0x80) == 0) {
                return Pair(value, pos)
            }
            shift += 7
            if (shift > 63) return Pair(null, pos)
        }
        return Pair(null, pos)
    }

    fun parseRawFields(buf: ByteArray, offset: Int = 0): Map<Int, Any> {
        val out = LinkedHashMap<Int, Any>()
        var pos = offset
        val n = buf.size
        while (pos < n) {
            val (key, nextPos) = readVarint(buf, pos)
            pos = nextPos
            if (key == null || key == 0L) break
            val fn = (key ushr 3).toInt()
            val wt = (key and 7L).toInt()
            if (fn <= 0) break
            when (wt) {
                0 -> {
                    val (v, np) = readVarint(buf, pos)
                    pos = np
                    if (v == null) break
                    if (!out.containsKey(fn)) out[fn] = v
                }
                1 -> {
                    if (pos + 8 > n) break
                    if (!out.containsKey(fn)) {
                        val v = ByteBuffer.wrap(buf, pos, 8).order(ByteOrder.LITTLE_ENDIAN).long
                        out[fn] = v
                    }
                    pos += 8
                }
                2 -> {
                    val (ln, np) = readVarint(buf, pos)
                    pos = np
                    if (ln == null || ln < 0L || pos + ln.toInt() > n) break
                    val raw = buf.copyOfRange(pos, pos + ln.toInt())
                    pos += ln.toInt()
                    if (!out.containsKey(fn)) out[fn] = raw
                }
                5 -> {
                    if (pos + 4 > n) break
                    if (!out.containsKey(fn)) {
                        val v = ByteBuffer.wrap(buf, pos, 4).order(ByteOrder.LITTLE_ENDIAN).int.toLong()
                        out[fn] = v
                    }
                    pos += 4
                }
                else -> break
            }
        }
        return out
    }

    fun extractJwtFallback(raw: ByteArray): String {
        if (raw.isEmpty()) return ""
        val latin = String(raw, Charsets.ISO_8859_1)
        return JWT_REGEX.find(latin)?.value.orEmpty()
    }

    fun decodeJwtPayload(token: String): JSONObject? {
        return try {
            val parts = token.split(".")
            if (parts.size != 3) return null
            var b64 = parts[1].replace('-', '+').replace('_', '/')
            while (b64.length % 4 != 0) b64 += "="
            val decoded = Base64.decode(b64, Base64.DEFAULT)
            JSONObject(String(decoded, Charsets.UTF_8))
        } catch (_: Exception) {
            null
        }
    }

    fun isJwtValid(token: String, bufferSec: Long = 120L): Boolean {
        val payload = decodeJwtPayload(token) ?: return false
        if (!payload.has("exp")) return true
        val exp = payload.optLong("exp", 0L)
        if (exp <= 0L) return true
        val nowSec = System.currentTimeMillis() / 1000L
        return exp > (nowSec + bufferSec)
    }

    private fun bytesToUtf8(v: Any?): String {
        return when (v) {
            is ByteArray -> String(v, Charsets.UTF_8).trim()
            is String -> v.trim()
            else -> ""
        }
    }

    private fun anyToInt(v: Any?): Int {
        return when (v) {
            is Long -> v.toInt()
            is Int -> v
            else -> 0
        }
    }

    fun extractProfileFromBuf(buf: ByteArray, fallbackUid: String): PlayerProfile? {
        val top = parseRawFields(buf)
        val basicRaw = top[1] as? ByteArray ?: return null
        if (basicRaw.size < 4) return null
        val basic = parseRawFields(basicRaw)
        val uidLong = (basic[1] as? Long) ?: 0L
        val nickname = bytesToUtf8(basic[3])
        val region = bytesToUtf8(basic[5]).uppercase()
        val level = anyToInt(basic[6])
        val exp = anyToInt(basic[7])
        val badges = anyToInt(basic[18])
        val likes = anyToInt(basic[21])

        var clan = ""
        val clanRaw = top[6] as? ByteArray
        if (clanRaw != null && clanRaw.size >= 2) {
            val clanFields = parseRawFields(clanRaw)
            clan = bytesToUtf8(clanFields[2])
        }

        if (uidLong == 0L && nickname.isBlank()) return null
        return PlayerProfile(
            uid = if (uidLong > 0L) uidLong.toString() else fallbackUid,
            nickname = nickname.ifBlank { "UID $fallbackUid" },
            region = region,
            level = level,
            exp = exp,
            likes = likes,
            clan = clan,
            badges = badges
        )
    }
}
