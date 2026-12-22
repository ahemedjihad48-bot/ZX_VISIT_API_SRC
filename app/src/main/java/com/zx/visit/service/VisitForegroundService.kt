package com.zx.visit.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import com.zx.visit.R
import com.zx.visit.core.AppConfigStore
import com.zx.visit.core.NativeShield
import com.zx.visit.engine.DirectOb56Engine
import com.zx.visit.engine.LocalVaultStore
import com.zx.visit.ui.MainActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import java.text.NumberFormat
import java.util.Locale
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.random.Random

class VisitForegroundService : Service() {

    companion object {
        const val ACTION_START = "com.zx.visit.START"
        const val ACTION_STOP = "com.zx.visit.STOP"
        const val EXTRA_UID = "uid"
        const val EXTRA_REGION = "region"
        const val EXTRA_TARGET = "target"
        const val EXTRA_DELAY = "delay"
        private const val CHANNEL_ID = "zx_visit_bg"
        private const val NOTIF_ID = 707
    }

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var activeJob: Job? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopVisitLoop("STOPPED")
                return START_NOT_STICKY
            }
            ACTION_START -> {
                val cfg = AppConfigStore.load(applicationContext)
                val uid = intent.getStringExtra(EXTRA_UID)?.trim().orEmpty()
                val region = intent.getStringExtra(EXTRA_REGION)?.trim().orEmpty().ifEmpty { "AUTO" }
                val target = intent.getIntExtra(EXTRA_TARGET, 10000).coerceIn(1, cfg.maxVisits)
                val speedDelay = intent.getFloatExtra(EXTRA_DELAY, cfg.defaultDelay).coerceIn(0.05f, 3.0f)
                if (uid.isNotEmpty()) {
                    startDirectVisit(uid, region, target, speedDelay, cfg.defaultConcurrency)
                }
            }
        }
        return START_STICKY
    }

    private fun startDirectVisit(uidStr: String, region: String, target: Int, speedDelay: Float, maxWorkers: Int) {
        activeJob?.cancel()
        createNotificationChannel()
        val notif = buildNotification("0 / ${formatNum(target)}", "Initializing...", 0)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC)
        } else {
            startForeground(NOTIF_ID, notif)
        }

        VisitStateBus.update {
            it.copy(
                running = true,
                uid = uidStr,
                region = region,
                nickname = "UID $uidStr",
                level = 0,
                sent = 0,
                target = target,
                speedPerSec = 0f,
                etaSec = 0,
                statusText = "RUNNING",
                error = ""
            )
        }
        VisitStateBus.log("INFO", "DIRECT ENGINE • uid=$uidStr reg=$region target=${formatNum(target)} delay=${speedDelay}s")

        activeJob = serviceScope.launch {
            NativeShield.enforce(applicationContext)
            val uidLong = uidStr.toLongOrNull()
            if (uidLong == null) {
                finishWithError("INVALID UID")
                return@launch
            }

            var tokens = LocalVaultStore.loadTokensForVisit(applicationContext, region)
            if (tokens.isEmpty()) {
                val regionsToLogin = if (region == "AUTO") {
                    LocalVaultStore.SUPPORTED_REGIONS.filter { LocalVaultStore.loadRegionAccounts(applicationContext, it).isNotEmpty() }
                } else {
                    listOf(LocalVaultStore.normalizeRegion(region))
                }
                if (regionsToLogin.isEmpty()) {
                    finishWithError("NO ACCOUNTS (ADD IN ADMIN)")
                    return@launch
                }
                for (r in regionsToLogin) {
                    val accCnt = LocalVaultStore.loadRegionAccounts(applicationContext, r).size
                    if (accCnt == 0) continue
                    VisitStateBus.log("INFO", "Logging in $accCnt $r accounts directly...")
                    val res = DirectOb56Engine.refreshRegionTokens(applicationContext, r, force = false, concurrency = 8) { d, tot, ok, fail ->
                        if (d == tot || d % 10 == 0) {
                            VisitStateBus.log("INFO", "[$r Login] $d/$tot OK:$ok FAIL:$fail")
                        }
                    }
                    VisitStateBus.log(if (res.valid > 0) "OK" else "ERR", "[$r] Active JWTs: ${res.valid} | Failed: ${res.failed}")
                }
                tokens = LocalVaultStore.loadTokensForVisit(applicationContext, region)
            }

            if (tokens.isEmpty()) {
                finishWithError("NO VALID JWT TOKENS")
                return@launch
            }

            VisitStateBus.log("INFO", "Probing UID $uidStr with ${tokens.size} tokens...")
            var probe = DirectOb56Engine.probeTarget(uidLong, tokens, region)
            if (!probe.ok && (probe.errorSummary.contains("401") || probe.errorSummary.contains("403"))) {
                val rRefresh = if (region == "AUTO") "BD" else LocalVaultStore.normalizeRegion(region)
                VisitStateBus.log("WARN", "Tokens expired -> refreshing $rRefresh...")
                DirectOb56Engine.refreshRegionTokens(applicationContext, rRefresh, force = true, concurrency = 8)
                tokens = LocalVaultStore.loadTokensForVisit(applicationContext, region)
                probe = DirectOb56Engine.probeTarget(uidLong, tokens, region)
            }

            if (!probe.ok || probe.profile == null) {
                finishWithError("PROBE FAIL: ${probe.errorSummary}")
                return@launch
            }

            val profile = probe.profile
            val detectedReg = profile.region.ifBlank { if (region == "AUTO") "BD" else region }
            val targetServer = probe.serverUrl
            val endpointUrl = "$targetServer/GetPlayerPersonalShow"
            val host = DirectOb56Engine.extractHost(targetServer)
            val payload = probe.payload

            val matched = if (detectedReg in setOf("IND", "IN")) {
                tokens.filter { it.region in setOf("IND", "IN") || it.serverUrl == targetServer }
            } else {
                tokens.filter { it.region !in setOf("IND", "IN") || it.serverUrl == targetServer }
            }
            val pool = (if (matched.isNotEmpty()) matched else tokens).map { it.token }.distinct().shuffled()
            if (pool.isEmpty()) {
                finishWithError("NO MATCHING $detectedReg TOKENS")
                return@launch
            }

            VisitStateBus.log(
                "OK",
                "LOCKED ${profile.nickname} [$detectedReg | LV:${profile.level}] • ${pool.size} workers (${probe.payloadMode})"
            )

            val verified = AtomicInteger(1)
            val failed = AtomicInteger(0)
            val throttled = AtomicInteger(0)
            val deadTokens = AtomicInteger(0)
            val attempts = AtomicInteger(1)
            val inFlight = AtomicInteger(0)
            val consecFail = AtomicInteger(0)
            val stopFlag = AtomicBoolean(false)
            val startMs = System.currentTimeMillis()
            val maxAttempts = maxOf(target + 100, (target * 1.45).toInt())
            val sem = Semaphore(minOf(maxWorkers, pool.size).coerceAtLeast(1))

            VisitStateBus.update {
                it.copy(
                    running = target > 1,
                    nickname = profile.nickname,
                    region = detectedReg,
                    level = profile.level,
                    sent = 1,
                    target = target,
                    statusText = if (target <= 1) "COMPLETED" else "RUNNING",
                    error = "",
                    profile = profile
                )
            }

            if (target > 1) {
                val monitorJob = launch {
                    var lastLogged = 1
                    while (isActive && !stopFlag.get()) {
                        delay(700L)
                        val cur = verified.get().coerceAtMost(target)
                        val elapsed = ((System.currentTimeMillis() - startMs) / 1000f).coerceAtLeast(0.5f)
                        val vps = cur / elapsed
                        val eta = if (vps > 0.1f) ((target - cur) / vps).toInt() else 0
                        val prog = ((cur.toLong() * 1000L) / target.toLong()).toInt().coerceIn(0, 1000)

                        VisitStateBus.update {
                            it.copy(
                                sent = cur,
                                speedPerSec = vps,
                                etaSec = eta,
                                profile = profile
                            )
                        }
                        updateNotification(
                            "${formatNum(cur)} / ${formatNum(target)}",
                            "${profile.nickname} • ${String.format(Locale.US, "%.0f", vps)}/s",
                            prog
                        )
                        if (cur - lastLogged >= 500) {
                            lastLogged = cur
                            VisitStateBus.log(
                                "OK",
                                "Sent ${formatNum(cur)}/${formatNum(target)} (${String.format(Locale.US, "%.0f", vps)}/s | dead:${deadTokens.get()} | fail:${failed.get()})"
                            )
                        }
                    }
                }

                try {
                    coroutineScope {
                        pool.mapIndexed { idx, tokenStr ->
                            async(Dispatchers.IO) {
                                var curDelayMs = (speedDelay * 1000f).toLong().coerceAtLeast(50L)
                                if (pool.size > 1) {
                                    val stagger = ((idx.toFloat() / pool.size) * minOf(curDelayMs / 2f, 300f)).toLong()
                                    if (stagger > 0) delay(stagger)
                                }
                                var failStreak = 0
                                var okStreak = 0

                                while (isActive && !stopFlag.get()) {
                                    if (verified.get() >= target) {
                                        stopFlag.set(true)
                                        break
                                    }
                                    if (attempts.get() >= maxAttempts) {
                                        stopFlag.set(true)
                                        break
                                    }
                                    if (verified.get() + inFlight.get() >= target) {
                                        delay(25L)
                                        continue
                                    }

                                    attempts.incrementAndGet()
                                    inFlight.incrementAndGet()
                                    val tReq = System.currentTimeMillis()
                                    var statusCode = 0
                                    var bodyLen = 0
                                    try {
                                        sem.withPermit {
                                            val req = DirectOb56Engine.buildVisitRequest(
                                                endpointUrl,
                                                host,
                                                tokenStr,
                                                payload,
                                                tReq / 1000L
                                            )
                                            DirectOb56Engine.httpClient.newCall(req).execute().use { resp ->
                                                val b = resp.body?.bytes()
                                                statusCode = resp.code
                                                bodyLen = b?.size ?: 0
                                            }
                                        }
                                    } catch (_: Exception) {
                                        statusCode = 0
                                        bodyLen = 0
                                    } finally {
                                        inFlight.decrementAndGet()
                                    }

                                    if (statusCode == 200 && bodyLen >= 16) {
                                        failStreak = 0
                                        okStreak++
                                        consecFail.set(0)
                                        if (okStreak >= 8 && curDelayMs > (speedDelay * 1000L).toLong()) {
                                            curDelayMs = maxOf((speedDelay * 1000L).toLong(), curDelayMs - 80L)
                                            okStreak = 0
                                        }
                                        val nowSent = verified.incrementAndGet()
                                        if (nowSent >= target) {
                                            stopFlag.set(true)
                                            break
                                        }
                                    } else if (statusCode == 401 || statusCode == 403) {
                                        failed.incrementAndGet()
                                        deadTokens.incrementAndGet()
                                        break
                                    } else if (statusCode == 429 || statusCode == 503 || (statusCode == 200 && bodyLen < 16)) {
                                        failStreak++
                                        okStreak = 0
                                        throttled.incrementAndGet()
                                        failed.incrementAndGet()
                                        consecFail.incrementAndGet()
                                        curDelayMs = minOf(1500L, curDelayMs + 220L)
                                        if (failStreak >= 6) {
                                            deadTokens.incrementAndGet()
                                            break
                                        }
                                        delay(maxOf(curDelayMs, 800L))
                                        continue
                                    } else {
                                        failStreak++
                                        okStreak = 0
                                        failed.incrementAndGet()
                                        consecFail.incrementAndGet()
                                        if (failStreak >= 6) {
                                            deadTokens.incrementAndGet()
                                            break
                                        }
                                    }

                                    if (consecFail.get() >= maxOf(200, pool.size * 4)) {
                                        stopFlag.set(true)
                                        break
                                    }

                                    val elapsedReq = System.currentTimeMillis() - tReq
                                    val jitter = Random.nextLong(0L, 35L)
                                    val waitMs = (curDelayMs + jitter) - elapsedReq
                                    if (waitMs > 0 && !stopFlag.get()) {
                                        delay(waitMs)
                                    }
                                }
                            }
                        }.awaitAll()
                    }
                } finally {
                    stopFlag.set(true)
                    monitorJob.cancel()
                }
            }

            val finalSent = verified.get().coerceAtMost(target)
            val totalSec = ((System.currentTimeMillis() - startMs) / 1000f).coerceAtLeast(0.1f)
            val doneStatus = if (finalSent >= target) "COMPLETED" else "DONE"
            VisitStateBus.log(
                "OK",
                "$doneStatus: ${formatNum(finalSent)}/${formatNum(target)} in ${String.format(Locale.US, "%.1f", totalSec)}s (fail:${failed.get()} dead:${deadTokens.get()})"
            )
            VisitStateBus.update {
                it.copy(
                    running = false,
                    sent = finalSent,
                    target = target,
                    etaSec = 0,
                    statusText = doneStatus,
                    error = "",
                    profile = profile
                )
            }
            updateNotification("${formatNum(finalSent)} / ${formatNum(target)}", doneStatus, 1000)
            stopForeground(STOP_FOREGROUND_DETACH)
            stopSelf()
        }
    }

    private fun finishWithError(msg: String) {
        VisitStateBus.log("ERR", "STOPPED: $msg")
        VisitStateBus.update {
            it.copy(running = false, statusText = "FAILED", error = msg, etaSec = 0)
        }
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun stopVisitLoop(status: String) {
        activeJob?.cancel()
        VisitStateBus.log("WARN", "USER STOPPED")
        VisitStateBus.update {
            it.copy(running = false, statusText = status, etaSec = 0)
        }
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "ZX VIP Visit Engine",
                NotificationManager.IMPORTANCE_LOW
            )
            val nm = getSystemService(NotificationManager::class.java)
            nm?.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(title: String, subtitle: String, progress: Int): Notification {
        val openIntent = Intent(this, MainActivity::class.java)
        val openPi = PendingIntent.getActivity(
            this,
            0,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val stopIntent = Intent(this, VisitForegroundService::class.java).apply {
            action = ACTION_STOP
        }
        val stopPi = PendingIntent.getService(
            this,
            1,
            stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_notif_bolt)
            .setContentTitle("ZX VIP Visit • $title")
            .setContentText(subtitle)
            .setProgress(1000, progress, progress == 0)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(openPi)
            .addAction(0, "STOP", stopPi)
            .build()
    }

    private fun updateNotification(title: String, subtitle: String, progress: Int) {
        val nm = getSystemService(NotificationManager::class.java)
        nm?.notify(NOTIF_ID, buildNotification(title, subtitle, progress))
    }

    private fun formatNum(v: Int): String = NumberFormat.getNumberInstance(Locale.US).format(v)

    override fun onDestroy() {
        activeJob?.cancel()
        serviceScope.cancel()
        super.onDestroy()
    }
}
