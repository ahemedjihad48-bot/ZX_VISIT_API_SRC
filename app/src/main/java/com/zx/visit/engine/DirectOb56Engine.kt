package com.zx.visit.engine

import android.content.Context
import android.util.Base64
import com.zx.visit.core.NativeShield
import com.zx.visit.service.PlayerProfile
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import okhttp3.ConnectionPool
import okhttp3.Dispatcher
import okhttp3.FormBody
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

data class ProbeResult(
    val ok: Boolean,
    val serverUrl: String = "",
    val profile: PlayerProfile? = null,
    val probeToken: String = "",
    val payload: ByteArray = ByteArray(0),
    val payloadMode: String = "",
    val errorSummary: String = ""
)

data class LoginBatchSummary(
    val loaded: Int,
    val valid: Int,
    val failed: Int,
    val lastError: String
)

object DirectOb56Engine {

    const val RELEASE_VERSION = "OB56"
    const val CLIENT_VERSION = "1.135.3"
    const val CLIENT_VERSION_CODE = "2019121489"
    const val GEN_UVER = "2018.4.12f1"
    const val GEN_UA_UNITY = "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)"

    private const val OAUTH_V2_URL = "https://100067.connect.garena.com/api/v2/oauth/guest/token:grant"
    private const val OAUTH_V1_URL = "https://100067.connect.garena.com/oauth/guest/token/grant"
    private const val CLIENT_ID = 100067

    private val LEGACY_AES_KEY = "Yg&tc%DEuh6%Zc^8".toByteArray(Charsets.UTF_8)
    private val LEGACY_AES_IV = "6oyZDr22E3ychjM%".toByteArray(Charsets.UTF_8)

    private val OB56_F102: ByteArray by lazy { Base64.decode("SlIXF1haXwhIUw4XDlgRDRc6XQUIVFxzCRQHahUHUltDa1oBYg==", Base64.DEFAULT) }
    private val OB56_F108: ByteArray by lazy { Base64.decode("R0dSRQEBAQB0AgAAocAy2pc5/KnUJnWzauLYux62I2Pbnpqs9eMbabukKfGWryqNB/xhMkFxj3thQQn6Otc3907QfYECcZYGq+Sgi5U1tO3ryCDzKnG17GwTaRuV/ybcP8BMe1aWF0O6OYWAzIL+ZTAF9BegWBT02ackpLDIiVTBQcdl3n7kgzz3LbVstlsEFED7yFy5AetqjDkZiWReGCM9QOtIhBHXHNqa8Ce5dG0FqNTq+nN9ud1Kh27ujMtafXaumsPHhqLmAbwOvVBpajSzsODmunS0YIzXOzpROs2p7dwF0j2tdLSEDZnhx6u32IDBUZgGEkumOu2kKlZY5FtzEdWn0OHR4XyVu4PJ8jxtX/oy7yqhMUCEcn//lXBPUZTi95zQLF3VQHox+t5l9TJG1/HyZy662Oy9XO8vVTWPIDB7gGQvK2lLs0u1Gj7r9hX54NyBV/Fa3qT7EYfa6vERQcX0KZvf6/XagC/8qi0sHc2g7Loq8vuVoDqTpgGJUI8dVaPodZ/BLxWJpAvndvlBJQEno6TFDPs8UnIgEYHGFaR5/3OyafTQrUJ+yVef7HFM5Ggh2xKF86psSsCMGNIJ3R22ZcSX8kkm+2P/wpkja8EriwqO7HsC+hvSoNFjtSUgcGqWrtpbcVFErW9DdgrBuOZNVRPE6wp7648fxFrMkqj3zud/7j40EalPuBkhqzR6YShNIDGJlneg7+EaT6QKRuU/89nh4zPeIV7qqxbY8WiFxF8aEc8o1P49CPWNNKCjJrubxDdPxevz+N94FjCwTRBnkTl8JqN/iRrrFyK3LDwheJ8HU9Y9UIsnBdYqS1Zxrvro6QLAQd6gS9v3FSOoW7uzeY4WITMBfUdRZlzR9vOVndXUjXhzVBuMCt5XMelLgXf2sIk=", Base64.DEFAULT) }
    private val OB56_BAK_F102: ByteArray by lazy { Base64.decode("QlAWEgBdXgBKVw9EXgcWDkpuDwIPXQ99XA98C1NdbQ8CYg==", Base64.DEFAULT) }
    private val OB56_BAK_F108: ByteArray by lazy { Base64.decode("R0dSRQEBAQB6AgAAz/iDOlvuWQblSRxjjm+hFKdE4+XhMerIIxCnaIR/uDWKgXSJwZRWJaE0RWjHVOrTb4jyUxO1dJ7sqqo6gfkda/Lvq1euxh9FkmGTPUasCDXxVpBoRdK/Cja8Lcv67NUvOYRR8CepYBA8VpKSlsJ5u0KKL7h31RpFOFPaba4Ipc9xd/+ZC3itz44T5Ow3up1lc/P8uzPyTEVc3wYv7D/5wvkg2+xAvSfxcD2/JYxqM1z8xqHaDqbY8TmMPDDLcWZP2lFbgepXS9Xp0X4PSJOh/Lya0Dl0dq4pxhgda9qu9ROd2mEg8juhVlTtu/m2Vq2Ikt6+jiyhS+YMWe+OAq+FIcP8e2ynK+aaASSZKmFJzjcgMQU6DekR0Laf2rXrMRHnvKQhTscMdw3OAlSWcw3g4GdOOpV0hyWWGTs5mqSseKd7qRSZu57d1Q1bt2t07ZuzT/3frRRcqoxifgmxuYRccaOLxLhVHXBqi8t5BqHbRqjii5MRDmSq/hnGX8oihxs0ehuxJ07zSqPcpaE1OAOZaZcAI1ZZaEcPAhYn+EBi6NaoalJ/1h6L8OX+anaga/M49DaasOvh8ZaNgUztdQTMx/5q+Gux6zouJD7e3DjXK0G0FMOYUA0xMhR7mRxYnNEJax09d3ws+ugHbwROGBLN/GRa9O6sqlfryGNq5TkMUrcgZ1TtVnS5TN8SSHj1ZoLPwQtMnCaVp0r7Y6R7EGrXZojPk2VU2dyjvPINo8X1KELcdEnDLEMju3SHU+tYOTA8SC47JUcatPdcUHNUpHjx8MbKtgHU5jZTxbx1bdXNaH1HsIJb2gtyj67zap22DNLo4t/gAalPxfd3MRfBPKfZfqNXjvOTPObbj1OUZlrr69TqNLfgCXRFGSVdoY4OjBHNPlQ=", Base64.DEFAULT) }

    private val OB56_AES_KEY: ByteArray by lazy { Base64.decode(NativeShield.resolveAesKeyB64(), Base64.DEFAULT) }
    private val OB56_AES_IV: ByteArray by lazy { Base64.decode(NativeShield.resolveAesIvB64(), Base64.DEFAULT) }
    private val GEN_HKEY: String by lazy { NativeShield.resolveHkey() }

    private val REGION_SERVERS = mapOf(
        "IND" to "https://clientbp.freefireind.in",
        "BR" to "https://client.us.freefiremobile.com",
        "US" to "https://client.us.freefiremobile.com",
        "SAC" to "https://client.us.freefiremobile.com",
        "NA" to "https://client.us.freefiremobile.com",
        "BD" to "https://clientbp.ppmainecoonghj.com",
        "SG" to "https://clientbp.ppmainecoonghj.com",
        "ID" to "https://clientbp.ppmainecoonghj.com",
        "TH" to "https://clientbp.ppmainecoonghj.com",
        "VN" to "https://clientbp.ppmainecoonghj.com",
        "ME" to "https://clientbp.ppmainecoonghj.com",
        "PK" to "https://clientbp.ppmainecoonghj.com"
    )

    private val AUTO_LOGIN_BASES = listOf(
        Pair("https://loginbp.ppmainecoonghj.com", "BD"),
        Pair("https://loginbp.freefireind.in", "IND"),
        Pair("https://client.ind.freefiremobile.com", "IND"),
        Pair("https://loginbp.ggblueshark.com", "SG"),
        Pair("https://loginbp.us.freefiremobile.com", "BR")
    )

    val CLUSTER_SERVERS = listOf(
        "https://clientbp.ppmainecoonghj.com",
        "https://clientbp.ggblueshark.com",
        "https://clientbp.freefireind.in",
        "https://client.ind.freefiremobile.com",
        "https://client.us.freefiremobile.com"
    )

    private val vercfgCache = ConcurrentHashMap<String, String>()
    @Volatile
    private var winPayloadMode: String? = null

    val httpClient: OkHttpClient by lazy {
        val trustAll = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
            override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        }
        val sslCtx = SSLContext.getInstance("TLS")
        sslCtx.init(null, arrayOf<TrustManager>(trustAll), SecureRandom())

        val dispatcher = Dispatcher().apply {
            maxRequests = 400
            maxRequestsPerHost = 400
        }
        OkHttpClient.Builder()
            .sslSocketFactory(sslCtx.socketFactory, trustAll)
            .hostnameVerifier { _, _ -> true }
            .dispatcher(dispatcher)
            .connectionPool(ConnectionPool(200, 60, TimeUnit.SECONDS))
            .connectTimeout(8, TimeUnit.SECONDS)
            .readTimeout(12, TimeUnit.SECONDS)
            .writeTimeout(10, TimeUnit.SECONDS)
            .retryOnConnectionFailure(true)
            .build()
    }

    fun getServerUrl(region: String, customUrl: String? = null): String {
        val c = customUrl?.trim().orEmpty()
        if (c.isNotEmpty()) {
            val full = if (c.startsWith("http")) c else "https://$c"
            return full.trimEnd('/')
        }
        return REGION_SERVERS[region.trim().uppercase()] ?: "https://clientbp.ppmainecoonghj.com"
    }

    fun extractHost(url: String): String {
        return url.replace(Regex("^https?://"), "").substringBefore("/")
    }

    private fun isIndServer(url: String): Boolean {
        val u = url.lowercase()
        return u.contains("freefireind") || u.contains(".ind.") || u.contains("clientind")
    }

    private fun sha256Bytes(s: String): ByteArray {
        return MessageDigest.getInstance("SHA-256").digest(s.toByteArray(Charsets.UTF_8))
    }

    private fun sha256Hex(s: String): String {
        val b = sha256Bytes(s)
        val sb = StringBuilder(b.size * 2)
        for (x in b) sb.append(String.format("%02x", x.toInt() and 0xFF))
        return sb.toString()
    }

    private fun hmacSha256Hex(key: ByteArray, data: ByteArray): String {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        val out = mac.doFinal(data)
        val sb = StringBuilder(out.size * 2)
        for (x in out) sb.append(String.format("%02x", x.toInt() and 0xFF))
        return sb.toString()
    }

    private fun deterministicUuid(seed: String): String {
        val h = sha256Hex(seed)
        return "${h.substring(0, 8)}-${h.substring(8, 12)}-4${h.substring(13, 16)}-a${h.substring(17, 20)}-${h.substring(20, 32)}"
    }

    private fun deterministicIp(seed: String, region: String): String {
        val h = sha256Bytes("ip:$region:$seed")
        val pairs = if (region.uppercase() in setOf("IND", "IN")) {
            arrayOf(intArrayOf(27, 56), intArrayOf(49, 36), intArrayOf(106, 200), intArrayOf(157, 48), intArrayOf(223, 178))
        } else {
            arrayOf(intArrayOf(103, 108), intArrayOf(103, 230), intArrayOf(27, 147), intArrayOf(118, 179), intArrayOf(103, 145))
        }
        val b0 = h[0].toInt() and 0xFF
        val b1 = h[1].toInt() and 0xFF
        val b2 = h[2].toInt() and 0xFF
        val p = pairs[b0 % pairs.size]
        return "${p[0]}.${p[1]}.${1 + (b1 % 253)}.${2 + (b2 % 251)}"
    }

    private fun aesEncrypt(raw: ByteArray, key: ByteArray, iv: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/CBC/PKCS5Padding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(iv))
        return cipher.doFinal(raw)
    }

    private fun aesDecrypt(raw: ByteArray, key: ByteArray, iv: ByteArray): ByteArray? {
        if (raw.size < 16 || raw.size % 16 != 0) return null
        return try {
            val cipher = Cipher.getInstance("AES/CBC/PKCS5Padding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(iv))
            cipher.doFinal(raw)
        } catch (_: Exception) {
            null
        }
    }

    fun createUidPayload(uid: Long, mode: String): ByteArray {
        val f2 = if (mode.endsWith("_f1")) byteArrayOf(0x10, 0x01) else byteArrayOf(0x10, 0x07)
        val raw = byteArrayOf(0x08) + ProtoCodec.encodeVarint(uid) + f2
        return if (mode.startsWith("legacy")) {
            aesEncrypt(raw, LEGACY_AES_KEY, LEGACY_AES_IV)
        } else {
            aesEncrypt(raw, OB56_AES_KEY, OB56_AES_IV)
        }
    }

    fun createUidPayloadVariants(uid: Long): List<Pair<String, ByteArray>> {
        val modes = mutableListOf("ob56_f7", "ob56_f1", "legacy_f7", "legacy_f1")
        val win = winPayloadMode
        if (win != null && win in modes) {
            modes.remove(win)
            modes.add(0, win)
        }
        return modes.map { Pair(it, createUidPayload(uid, it)) }
    }

    fun extractProfile(responseBytes: ByteArray, fallbackUid: String): PlayerProfile? {
        if (responseBytes.isEmpty()) return null
        val candidates = ArrayList<ByteArray>()
        candidates.add(responseBytes)
        aesDecrypt(responseBytes, OB56_AES_KEY, OB56_AES_IV)?.let { candidates.add(it) }
        aesDecrypt(responseBytes, LEGACY_AES_KEY, LEGACY_AES_IV)?.let { candidates.add(it) }
        for (buf in candidates) {
            val prof = ProtoCodec.extractProfileFromBuf(buf, fallbackUid)
            if (prof != null) return prof
        }
        return null
    }

    private fun fetchVercfgSign(region: String): String {
        val reg = LocalVaultStore.normalizeRegion(region)
        vercfgCache[reg]?.let { return it }
        val url = "https://version.ggwhitehawk.com/live/ver.php?version=$CLIENT_VERSION&lang=en&device=android&channel=android&appstore=googleplay&region=$reg&whitelist_version=1.3.0&whitelist_sp_version=1.0.0"
        return try {
            val req = Request.Builder().url(url).get().build()
            httpClient.newCall(req).execute().use { resp ->
                if (resp.isSuccessful) {
                    val txt = resp.body?.string().orEmpty()
                    val sign = JSONObject(txt).optString("vercfg_sign", "")
                    vercfgCache[reg] = sign
                    sign
                } else {
                    vercfgCache[reg] = ""
                    ""
                }
            }
        } catch (_: Exception) {
            vercfgCache[reg] = ""
            ""
        }
    }

    private fun fetchGuestOAuth(uid: String, password: String, devUuid: String): Pair<Pair<String, String>?, String> {
        val deviceId = "02-$devUuid"
        val uaV2 = "GarenaMSDK/4.0.44(samsung SM-A525F;Android 13;en;BD;app $CLIENT_VERSION $CLIENT_VERSION_CODE;)"
        val uidVal = if (uid.all { it.isDigit() }) uid else "\"$uid\""
        val rawBody = "{\"client_id\":$CLIENT_ID,\"client_secret\":\"$GEN_HKEY\",\"client_type\":2,\"device_id\":\"$deviceId\",\"password\":\"$password\",\"response_type\":\"token\",\"uid\":$uidVal}"
        val bodyBytes = rawBody.toByteArray(Charsets.UTF_8)
        val sig = hmacSha256Hex(GEN_HKEY.toByteArray(Charsets.UTF_8), bodyBytes)

        var lastErr = "oauth_fail"
        try {
            val reqV2 = Request.Builder()
                .url(OAUTH_V2_URL)
                .header("User-Agent", uaV2)
                .header("Authorization", "Signature $sig")
                .header("Accept", "application/json")
                .header("Connection", "Keep-Alive")
                .header("Content-Type", "application/json; charset=utf-8")
                .post(bodyBytes.toRequestBody("application/json; charset=utf-8".toMediaType()))
                .build()
            httpClient.newCall(reqV2).execute().use { resp ->
                val txt = resp.body?.string().orEmpty()
                val j = try { JSONObject(txt) } catch (_: Exception) { JSONObject() }
                val tokObj = j.optJSONObject("data") ?: j
                val at = tokObj.optString("access_token", "")
                val oid = tokObj.optString("open_id", "")
                if (resp.code == 200 && at.isNotEmpty() && oid.isNotEmpty()) {
                    return Pair(Pair(oid, at), "OK")
                }
                val codeTxt = j.optString("code", j.optString("error", txt.take(24)))
                lastErr = "OAuthV2_${resp.code}_$codeTxt"
            }
        } catch (e: Exception) {
            lastErr = "OAuthV2_${e.javaClass.simpleName}"
        }

        try {
            val form = FormBody.Builder()
                .add("uid", uid)
                .add("password", password)
                .add("response_type", "token")
                .add("client_type", "2")
                .add("client_secret", GEN_HKEY)
                .add("client_id", CLIENT_ID.toString())
                .build()
            val reqV1 = Request.Builder()
                .url(OAUTH_V1_URL)
                .header("User-Agent", "GarenaMSDK/4.0.19P8(ASUS_Z01QD ;Android 12;en;US;)")
                .header("Connection", "Keep-Alive")
                .post(form)
                .build()
            httpClient.newCall(reqV1).execute().use { resp ->
                if (resp.code == 200) {
                    val j = JSONObject(resp.body?.string().orEmpty())
                    val at = j.optString("access_token", "")
                    val oid = j.optString("open_id", "")
                    if (at.isNotEmpty() && oid.isNotEmpty()) {
                        return Pair(Pair(oid, at), "OK")
                    }
                }
                lastErr = "$lastErr|V1_${resp.code}"
            }
        } catch (e: Exception) {
            lastErr = "$lastErr|V1_${e.javaClass.simpleName}"
        }
        return Pair(null, lastErr)
    }

    private fun buildMajorLoginPayload(
        openId: String,
        accessToken: String,
        devUuid: String,
        stableIp: String,
        region: String,
        variant: String,
        vercfgSign: String
    ): Pair<ByteArray, Long> {
        val ts = System.currentTimeMillis() / 1000L
        val fmt = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }
        val syncStr = fmt.format(Date((ts + 21600L) * 1000L))
        val isInd = region.uppercase() in setOf("IND", "IN")
        val libPath = if (isInd) {
            "/data/app/~~OlJmIW-Yzl-44x2WnJP4Nw==/com.garena.game.ffi-_eDk_pQQMiFk1YUeqwJBvQ==/lib/arm64"
        } else {
            "/data/app/com.dts.freefireth-luEmAzOfnaLrcevaINXDzw==/lib/arm64"
        }
        val apkPath = if (isInd) {
            "dd9d4c174e0472d34b7fd34bd5924bc9|/data/app/~~OlJmIW-Yzl-44x2WnJP4Nw==/com.garena.game.ffi-_eDk_pQQMiFk1YUeqwJBvQ==/base.apk"
        } else {
            "2005116b63d621a3d42d55a46afff998|/data/app/com.dts.freefireth-luEmAzOfnaLrcevaINXDzw==/base.apk"
        }
        val hotfix106 = if (isInd) {
            "https://dl-tata.freefireind.in/live/ABHotUpdates/|https://core-tata.freefireind.in/live/ABHotUpdates/|dff941d41e6e3a9e76f05ed71fdc8d87"
        } else {
            "https://dl-bs.ggpolarbear.com/live/ABHotUpdates/|https://core-bs.ggpolarbear.com/live/ABHotUpdates/|6a424c8e961f5b2ca2bb70259b5a2685"
        }

        val fields: Map<Int, Any> = if (variant == "OB56_BAK") {
            val sign107 = vercfgSign.ifEmpty { "1.108e74e66cea27d2" }
            mapOf(
                3 to syncStr,
                4 to "free fire",
                5 to 1,
                7 to CLIENT_VERSION,
                8 to "Android OS 13 / API-33 (TP1A.220624.014)",
                9 to "Handheld",
                10 to "WIFI",
                11 to "WIFI",
                12 to 1610,
                13 to 720,
                14 to "272",
                15 to "ARM64 FP ASIMD AES | 5606 | 8",
                16 to 7659,
                17 to "Adreno (TM) 610",
                18 to "OpenGL ES 3.2 V@0615.98 (GIT@0c393b63cf, I94e2bd5684, 1746191168) (Date:05/02/25)",
                19 to "Google|$devUuid",
                20 to stableIp,
                21 to "en",
                22 to openId,
                23 to "4",
                24 to "Handheld",
                25 to "samsung SM-S908E",
                26 to if (isInd) "IND" else region.uppercase(),
                29 to accessToken,
                30 to 1,
                41 to "WIFI",
                42 to "WIFI",
                57 to "7428b253defc164018c604a1ebbfebdf",
                60 to 105308,
                61 to 71075,
                62 to 2425,
                64 to 71203,
                65 to 105308,
                66 to 71203,
                67 to 105308,
                73 to 2,
                74 to if (isInd) libPath else "/data/app/com.dts.freefireth-IvlePL3CBy1rVOMJGfd-wA==/lib/arm64",
                76 to 1,
                77 to if (isInd) apkPath else "2005116b63d621a3d42d55a46afff998|/data/app/com.dts.freefireth-IvlePL3CBy1rVOMJGfd-wA==/base.apk",
                78 to 3,
                79 to 2,
                81 to "64",
                83 to CLIENT_VERSION_CODE,
                85 to 3,
                86 to "OpenGLES2",
                87 to 4095,
                88 to 4,
                92 to 10123,
                93 to "android",
                94 to "KqsHT60SZJ2vbUIUIKXlL1vAhOPCowY+c96F3FQ1xVV6FLAULrqvG8rcurMU2tygUYH9ae+rcUYyH9rNoJ/pdHo7KP0=",
                95 to 21111207,
                96 to "{\"cur_rate\":null,\"support_etc2\":false}",
                97 to 1,
                99 to "4",
                100 to "4",
                102 to OB56_BAK_F102,
                104 to 49863,
                105 to 1,
                106 to if (isInd) hotfix106 else "https://dl-bs.ggpolarbear.com/live/ABHotUpdates/|https://core-bs.ggpolarbear.com/live/ABHotUpdates/|ac2c27398b1d5d95a4b6b6e04fa94066",
                107 to sign107,
                108 to OB56_BAK_F108
            )
        } else {
            val sign107 = if (vercfgSign.isNotEmpty() && variant == "OB56_LIVE") vercfgSign else "1.d730388340c30660"
            mapOf(
                3 to syncStr,
                4 to "free fire",
                5 to 1,
                7 to CLIENT_VERSION,
                8 to "Android OS 9 / API-28 (TP1A.220624.014/S908EXXS2BWA2)",
                9 to "Handheld",
                10 to "AT&T",
                11 to "WIFI",
                12 to 1280,
                13 to 720,
                14 to "240",
                15 to "ARMv7 VFPv3 NEON | 2000 | 2",
                16 to 2998,
                17 to "Adreno (TM) 540",
                18 to "OpenGL ES 3.2 (4.5.0 NVIDIA 560.94)",
                19 to "Google|$devUuid",
                20 to stableIp,
                21 to "en",
                22 to openId,
                23 to "4",
                24 to "Handheld",
                25 to "samsung SM-S908E",
                26 to if (isInd) "IND" else region.uppercase(),
                29 to accessToken,
                30 to 1,
                41 to "AT&T",
                42 to "WIFI",
                57 to "7428b253defc164018c604a1ebbfebdf",
                60 to 128886,
                61 to 113791,
                62 to 7998,
                63 to 5785,
                64 to 120361,
                65 to 128886,
                66 to 120361,
                67 to 128886,
                73 to 1,
                74 to libPath,
                76 to 1,
                77 to apkPath,
                78 to 3,
                79 to 2,
                81 to "64",
                83 to CLIENT_VERSION_CODE,
                85 to 3,
                86 to "OpenGLES2",
                87 to 4095,
                88 to 4,
                92 to 9622,
                93 to "android",
                94 to "KqsHT1hO1xhyQE4gOz5eq2jezkBXoumfV0v2eLvK19diMOQRnISUlcWJWKey66B09v/TlkvzDswFhx5cm+ApsbUHZxg=",
                95 to 61111207,
                96 to "{\"cur_rate\":null,\"support_etc2\":false}",
                97 to 1,
                98 to 1,
                99 to "4",
                100 to "4",
                102 to OB56_F102,
                104 to 66549,
                105 to 1,
                106 to hotfix106,
                107 to sign107,
                108 to OB56_F108
            )
        }
        val proto = ProtoCodec.buildProto(fields)
        return Pair(aesEncrypt(proto, OB56_AES_KEY, OB56_AES_IV), ts)
    }

    private fun extractMajorLogin(rawBytes: ByteArray, fallbackRegion: String): CachedToken? {
        val candidates = ArrayList<ByteArray>()
        aesDecrypt(rawBytes, OB56_AES_KEY, OB56_AES_IV)?.let { candidates.add(it) }
        candidates.add(rawBytes)

        var jwt = ""
        var serverUrl = ""
        for (buf in candidates) {
            if (jwt.isEmpty()) {
                val fields = ProtoCodec.parseRawFields(buf)
                val f8 = fields[8] as? ByteArray
                if (f8 != null) {
                    val s = String(f8, Charsets.UTF_8).trim()
                    if (s.startsWith("eyJ")) jwt = s
                }
                val f10 = fields[10] as? ByteArray
                if (f10 != null && serverUrl.isEmpty()) {
                    val s = String(f10, Charsets.UTF_8).trim()
                    if (s.contains("client")) {
                        serverUrl = if (s.startsWith("http")) s.trimEnd('/') else "https://$s".trimEnd('/')
                    }
                }
                if (jwt.isEmpty()) jwt = ProtoCodec.extractJwtFallback(buf)
            }
            if (serverUrl.isEmpty()) {
                val txt = String(buf, Charsets.ISO_8859_1)
                val m = Regex("https?://[a-zA-Z0-9._-]+client[a-zA-Z0-9._-]*").find(txt)
                if (m != null) serverUrl = m.value.trimEnd('/')
            }
        }
        if (jwt.isEmpty()) return null

        val meta = ProtoCodec.decodeJwtPayload(jwt)
        val lockReg = meta?.optString("lock_region", "")?.uppercase().orEmpty()
        val jwtReg = meta?.optString("region", "")?.uppercase().orEmpty()
        val finalReg = when {
            isIndServer(serverUrl) -> "IND"
            lockReg in REGION_SERVERS || lockReg == "IN" -> LocalVaultStore.normalizeRegion(lockReg)
            jwtReg in REGION_SERVERS || jwtReg == "IN" -> LocalVaultStore.normalizeRegion(jwtReg)
            else -> LocalVaultStore.normalizeRegion(fallbackRegion)
        }
        val finalSrv = if (serverUrl.isNotEmpty()) serverUrl else getServerUrl(finalReg)
        return CachedToken(
            uid = "",
            token = jwt,
            region = finalReg,
            serverUrl = finalSrv,
            updatedAt = System.currentTimeMillis() / 1000L
        )
    }

    fun loginSingleAccount(acc: GuestAccount): Pair<CachedToken?, String> {
        val devUuid = deterministicUuid("visit:${acc.uid}")
        val pref = LocalVaultStore.normalizeRegion(acc.region)
        val stableIp = deterministicIp(acc.uid, pref)

        val (oauth, oauthErr) = fetchGuestOAuth(acc.uid, acc.password, devUuid)
        if (oauth == null) return Pair(null, oauthErr)
        val (openId, accessToken) = oauth

        val bases = AUTO_LOGIN_BASES.toMutableList()
        if (pref == "IND") {
            bases.sortBy { if (it.second == "IND") 0 else 1 }
        } else if (pref == "BR") {
            bases.sortBy { if (it.second == "BR") 0 else 1 }
        }

        val variants = listOf("OB56_EXACT", "OB56_LIVE", "OB56_BAK")
        var lastErr = "ml_fail"

        for ((loginBase, regGuess) in bases) {
            val verSign = vercfgCache[regGuess].orEmpty()
            val loginHost = extractHost(loginBase)
            for (variant in variants) {
                if (variant == "OB56_LIVE" && verSign.isEmpty()) continue
                val (bodyBytes, syncTs) = buildMajorLoginPayload(
                    openId = openId,
                    accessToken = accessToken,
                    devUuid = devUuid,
                    stableIp = stableIp,
                    region = pref,
                    variant = variant,
                    vercfgSign = verSign
                )
                val req = Request.Builder()
                    .url("$loginBase/MajorLogin")
                    .header("Accept", "*/*")
                    .header("Authorization", "Bearer")
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .header("Host", loginHost)
                    .header("ReleaseVersion", RELEASE_VERSION)
                    .header("User-Agent", GEN_UA_UNITY)
                    .header("X-GA", "v1 1")
                    .header("X-GA-SV", syncTs.toString())
                    .header("X-Unity-Version", GEN_UVER)
                    .post(bodyBytes.toRequestBody("application/x-www-form-urlencoded".toMediaType()))
                    .build()
                try {
                    httpClient.newCall(req).execute().use { resp ->
                        val raw = resp.body?.bytes() ?: ByteArray(0)
                        if (resp.code == 200 && raw.isNotEmpty()) {
                            val parsed = extractMajorLogin(raw, pref)
                            if (parsed != null) {
                                return Pair(parsed.copy(uid = acc.uid), "OK")
                            }
                            lastErr = "ML_200_NO_JWT_$regGuess"
                        } else if (resp.code == 404) {
                            lastErr = "ML_404_$regGuess"
                            break
                        } else {
                            lastErr = "ML_${resp.code}_$regGuess"
                        }
                    }
                } catch (e: Exception) {
                    lastErr = "ML_${e.javaClass.simpleName}_$regGuess"
                    break
                }
            }
        }
        return Pair(null, lastErr)
    }

    suspend fun refreshRegionTokens(
        context: Context,
        region: String,
        force: Boolean,
        concurrency: Int = 8,
        onProgress: ((done: Int, total: Int, ok: Int, fail: Int) -> Unit)? = null
    ): LoginBatchSummary = withContext(Dispatchers.IO) {
        val reg = LocalVaultStore.normalizeRegion(region)
        val accounts = LocalVaultStore.loadRegionAccounts(context, reg)
        val existing = LocalVaultStore.loadRegionTokens(context, reg)
        if (accounts.isEmpty()) {
            return@withContext LoginBatchSummary(0, existing.size, 0, "No accounts in $reg")
        }

        val cacheByUid = LinkedHashMap<String, CachedToken>()
        for (t in existing) {
            if (t.uid.isNotBlank() && ProtoCodec.isJwtValid(t.token)) {
                cacheByUid[t.uid] = t
            }
        }

        val pending = accounts.filter { acc ->
            force || !cacheByUid.containsKey(acc.uid)
        }
        if (pending.isEmpty()) {
            return@withContext LoginBatchSummary(accounts.size, cacheByUid.size, 0, "")
        }

        fetchVercfgSign(reg)

        val sem = Semaphore(concurrency.coerceIn(1, 12))
        var doneCnt = 0
        var okCnt = 0
        var failCnt = 0
        var lastErr = ""
        val lock = Any()

        coroutineScope {
            pending.map { acc ->
                async(Dispatchers.IO) {
                    sem.withPermit {
                        val (tok, err) = loginSingleAccount(acc)
                        synchronized(lock) {
                            doneCnt++
                            if (tok != null) {
                                cacheByUid[acc.uid] = tok
                                okCnt++
                            } else {
                                failCnt++
                                if (lastErr.isEmpty()) lastErr = err
                            }
                            onProgress?.invoke(doneCnt, pending.size, okCnt, failCnt)
                        }
                    }
                }
            }.awaitAll()
        }

        val allValid = cacheByUid.values.toList()
        LocalVaultStore.saveRegionTokens(context, reg, allValid, merge = !force)
        LoginBatchSummary(accounts.size, allValid.size, failCnt, lastErr)
    }

    fun buildVisitRequest(endpointUrl: String, host: String, token: String, payload: ByteArray, tsSec: Long): Request {
        return Request.Builder()
            .url(endpointUrl)
            .header("Accept", "*/*")
            .header("Authorization", "Bearer $token")
            .header("Connection", "Keep-Alive")
            .header("Content-Type", "application/x-www-form-urlencoded")
            .header("Host", host)
            .header("ReleaseVersion", RELEASE_VERSION)
            .header("User-Agent", GEN_UA_UNITY)
            .header("X-GA", "v1 1")
            .header("X-GA-SV", tsSec.toString())
            .header("X-Unity-Version", GEN_UVER)
            .post(payload.toRequestBody("application/x-www-form-urlencoded".toMediaType()))
            .build()
    }

    fun probeTarget(uid: Long, tokens: List<CachedToken>, preferredRegion: String): ProbeResult {
        if (tokens.isEmpty()) {
            return ProbeResult(ok = false, errorSummary = "No valid JWT tokens loaded")
        }
        val shuffled = tokens.shuffled()
        val tokensByServer = LinkedHashMap<String, MutableList<String>>()
        val regionByServer = HashMap<String, String>()
        val pref = preferredRegion.trim().uppercase().let { if (it == "IN") "IND" else it }

        if (pref in LocalVaultStore.SUPPORTED_REGIONS) {
            val psrv = getServerUrl(pref)
            val ptoks = shuffled.filter { it.region.equals(pref, true) }.map { it.token }.take(5).toMutableList()
            if (ptoks.isNotEmpty()) {
                tokensByServer[psrv] = ptoks
                regionByServer[psrv] = pref
            }
        }
        for (entry in shuffled) {
            val srv = getServerUrl(entry.region, entry.serverUrl)
            val list = tokensByServer.getOrPut(srv) { ArrayList() }
            if (list.size < 5 && !list.contains(entry.token)) list.add(entry.token)
            regionByServer.putIfAbsent(srv, entry.region)
        }
        for (srv in CLUSTER_SERVERS) {
            if (!tokensByServer.containsKey(srv)) {
                tokensByServer[srv] = shuffled.take(2).map { it.token }.toMutableList()
                regionByServer[srv] = if (isIndServer(srv)) "IND" else "BD"
            }
        }

        val variants = createUidPayloadVariants(uid)
        val errors = LinkedHashMap<String, String>()
        var fallback: ProbeResult? = null

        for ((modeName, payload) in variants) {
            for ((srv, tokList) in tokensByServer) {
                val url = "$srv/GetPlayerPersonalShow"
                val host = extractHost(srv)
                for (tok in tokList) {
                    val req = buildVisitRequest(url, host, tok, payload, System.currentTimeMillis() / 1000L)
                    try {
                        httpClient.newCall(req).execute().use { resp ->
                            val body = resp.body?.bytes() ?: ByteArray(0)
                            if (resp.code != 200) {
                                errors["$host:$modeName"] = "HTTP_${resp.code}"
                                if (resp.code in setOf(401, 403, 429, 503)) continue
                                break
                            }
                            if (body.size < 16) {
                                errors["$host:$modeName"] = "EMPTY_${body.size}B"
                                break
                            }
                            val prof = extractProfile(body, uid.toString())
                            if (prof != null) {
                                winPayloadMode = modeName
                                return ProbeResult(
                                    ok = true,
                                    serverUrl = srv,
                                    profile = prof,
                                    probeToken = tok,
                                    payload = payload,
                                    payloadMode = modeName
                                )
                            }
                            if (fallback == null && body.size >= 32) {
                                fallback = ProbeResult(
                                    ok = true,
                                    serverUrl = srv,
                                    profile = PlayerProfile(
                                        uid = uid.toString(),
                                        nickname = "UID $uid",
                                        region = regionByServer[srv] ?: "BD"
                                    ),
                                    probeToken = tok,
                                    payload = payload,
                                    payloadMode = modeName
                                )
                            }
                        }
                    } catch (e: Exception) {
                        errors["$host:$modeName"] = e.javaClass.simpleName
                        break
                    }
                }
            }
        }

        if (fallback != null) {
            winPayloadMode = fallback.payloadMode
            return fallback
        }
        val summary = errors.entries.take(3).joinToString(", ") { "${it.key}=${it.value}" }
        return ProbeResult(ok = false, errorSummary = summary.ifEmpty { "Server unreachable" })
    }
}
