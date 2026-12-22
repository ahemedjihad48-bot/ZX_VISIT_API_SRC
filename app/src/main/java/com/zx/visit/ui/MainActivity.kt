package com.zx.visit.ui

import android.Manifest
import android.animation.ObjectAnimator
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.text.Editable
import android.text.SpannableStringBuilder
import android.text.Spanned
import android.text.TextWatcher
import android.text.style.ForegroundColorSpan
import android.view.LayoutInflater
import android.view.View
import android.view.animation.DecelerateInterpolator
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.lifecycle.lifecycleScope
import com.google.android.material.bottomsheet.BottomSheetDialog
import com.zx.visit.R
import com.zx.visit.core.AppConfigStore
import com.zx.visit.core.NativeShield
import com.zx.visit.databinding.ActivityMainBinding
import com.zx.visit.engine.DirectOb56Engine
import com.zx.visit.engine.LocalVaultStore
import com.zx.visit.model.RegionCatalog
import com.zx.visit.model.RegionItem
import com.zx.visit.service.LogLine
import com.zx.visit.service.PlayerProfile
import com.zx.visit.service.VisitForegroundService
import com.zx.visit.service.VisitStateBus
import com.zx.visit.service.VisitUiState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.NumberFormat
import java.util.Locale

class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding
    private var selectedRegion: RegionItem = RegionCatalog.items.first()
    private var selectedCount: Int = 10000
    private var selectedDelay: Float = 0.35f
    private var maxLimit: Int = 100000
    private var isRunning: Boolean = false
    private var checkingInfo: Boolean = false
    private var pendingUid: String? = null
    private var pendingRegion: String = "AUTO"
    private var pendingTarget: Int = 10000

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) {
        val uid = pendingUid
        pendingUid = null
        if (!uid.isNullOrEmpty()) {
            launchVisitService(uid, pendingRegion, pendingTarget)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        NativeShield.enforce(applicationContext)

        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        applySavedConfigToUi()
        setupViews()
        renderRecentUids()
        observeEngineState()
        animateEntrance()
        if (VisitStateBus.state.value.logs.isEmpty()) {
            val stats = LocalVaultStore.getRegionCounts(this)
            val totalAcc = stats.values.sumOf { it.first }
            val totalTok = stats.values.sumOf { it.second }
            VisitStateBus.log("INFO", "Direct Engine v4.0 (No Vercel) • Acc:$totalAcc JWT:$totalTok")
        }
    }

    override fun onResume() {
        super.onResume()
        applySavedConfigToUi()
    }

    private fun applySavedConfigToUi() {
        val cfg = AppConfigStore.load(this)
        maxLimit = cfg.maxVisits
        selectedDelay = cfg.defaultDelay
        binding.tvChannelLink.text = cfg.channelHandle
        binding.tvMaxHint.text = "COUNT (MAX ${maxLimit / 1000}K)"

        if (cfg.maintenance) {
            binding.tvNoticeBanner.text = "MAINTENANCE: ${cfg.maintenanceMsg}"
            binding.tvNoticeBanner.visibility = View.VISIBLE
        } else if (cfg.notice.isNotBlank()) {
            binding.tvNoticeBanner.text = cfg.notice
            binding.tvNoticeBanner.visibility = View.VISIBLE
        } else {
            binding.tvNoticeBanner.visibility = View.GONE
        }
    }

    private fun setupViews() {
        binding.tvChannelLink.setOnClickListener {
            val url = AppConfigStore.load(this).channelUrl
            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
        }

        binding.btnOpenAdmin.setOnClickListener {
            startActivity(Intent(this, AdminPanelActivity::class.java))
            overridePendingTransition(android.R.anim.fade_in, android.R.anim.fade_out)
        }

        binding.btnRegionSelector.setOnClickListener { openRegionPicker() }

        binding.btnPasteUid.setOnClickListener {
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
            val raw = cm?.primaryClip?.getItemAt(0)?.coerceToText(this)?.toString().orEmpty()
            val digits = raw.filter { it.isDigit() }
            if (digits.length >= 5) {
                binding.etUid.setText(digits)
                binding.etUid.setSelection(digits.length)
                VisitStateBus.log("INFO", "Pasted UID: $digits")
            } else {
                Toast.makeText(this, "No valid UID in clipboard", Toast.LENGTH_SHORT).show()
            }
        }

        binding.btnCheckInfo.setOnClickListener {
            if (!checkingInfo) {
                fetchAccountInfoDirect()
            }
        }

        val countChips = listOf(
            binding.chip1k to 1000,
            binding.chip5k to 5000,
            binding.chip10k to 10000,
            binding.chip25k to 25000,
            binding.chip50k to 50000,
            binding.chip100k to 100000
        )

        countChips.forEach { (chipView, countVal) ->
            chipView.setOnClickListener {
                val clamped = countVal.coerceAtMost(maxLimit)
                selectedCount = clamped
                binding.etCustomCount.setText(clamped.toString())
                highlightCountChip(countChips, clamped)
                if (!isRunning) {
                    binding.tvVisitCounter.text = "0 / ${formatNum(selectedCount)}"
                }
            }
        }

        binding.etCustomCount.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
            override fun afterTextChanged(s: Editable?) {
                val v = s?.toString()?.trim()?.toIntOrNull() ?: return
                val clamped = v.coerceIn(1, maxLimit)
                selectedCount = clamped
                highlightCountChip(countChips, clamped)
                if (!isRunning) {
                    binding.tvVisitCounter.text = "0 / ${formatNum(selectedCount)}"
                }
            }
        })

        val speedChips = listOf(
            binding.chipSpeedSafe to 0.75f,
            binding.chipSpeedFast to 0.35f,
            binding.chipSpeedTurbo to 0.20f
        )

        speedChips.forEach { (chipView, delayVal) ->
            chipView.setOnClickListener {
                selectedDelay = delayVal
                speedChips.forEach { (v, d) ->
                    val active = d == delayVal
                    v.setBackgroundResource(if (active) R.drawable.bg_chip_selected else R.drawable.bg_chip_idle)
                    v.setTextColor(
                        ContextCompat.getColor(
                            this,
                            if (active) R.color.text_primary else R.color.text_secondary
                        )
                    )
                }
                VisitStateBus.log("INFO", "Speed: ${chipView.text} (${delayVal}s)")
            }
        }

        binding.btnCopyLogs.setOnClickListener {
            val allText = VisitStateBus.state.value.logs.joinToString("
") { "[${it.time}] [${it.level}] ${it.text}" }
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
            cm?.setPrimaryClip(ClipData.newPlainText("ZX Logs", allText))
            Toast.makeText(this, "Logs copied", Toast.LENGTH_SHORT).show()
        }

        binding.btnClearLogs.setOnClickListener {
            VisitStateBus.clearLogs()
        }

        binding.btnAction.setOnClickListener { view ->
            view.animate().scaleX(0.97f).scaleY(0.97f).setDuration(75).withEndAction {
                view.animate().scaleX(1f).scaleY(1f).setDuration(75).start()
            }.start()

            if (isRunning) {
                val stopIntent = Intent(this, VisitForegroundService::class.java).apply {
                    action = VisitForegroundService.ACTION_STOP
                }
                startService(stopIntent)
            } else {
                val cfg = AppConfigStore.load(this)
                if (cfg.maintenance) {
                    Toast.makeText(this, cfg.maintenanceMsg.ifBlank { "Maintenance active" }, Toast.LENGTH_SHORT).show()
                    VisitStateBus.log("WARN", "Blocked: maintenance mode active")
                    return@setOnClickListener
                }
                val uid = binding.etUid.text?.toString()?.trim().orEmpty()
                if (uid.length < 5 || !uid.all { it.isDigit() }) {
                    Toast.makeText(this, "Enter valid UID", Toast.LENGTH_SHORT).show()
                    return@setOnClickListener
                }
                val rawCount = binding.etCustomCount.text?.toString()?.trim()?.toIntOrNull() ?: selectedCount
                val finalCount = rawCount.coerceIn(1, maxLimit)
                selectedCount = finalCount
                AppConfigStore.addRecentUid(this, uid)
                renderRecentUids()
                startVisitWithJustInTimePermission(uid, selectedRegion.code, finalCount)
            }
        }
    }

    private fun highlightCountChip(chips: List<Pair<TextView, Int>>, activeCount: Int) {
        chips.forEach { (v, c) ->
            val active = c == activeCount
            v.setBackgroundResource(if (active) R.drawable.bg_chip_selected else R.drawable.bg_chip_idle)
            v.setTextColor(
                ContextCompat.getColor(
                    this,
                    if (active) R.color.text_primary else R.color.text_secondary
                )
            )
        }
    }

    private fun renderRecentUids() {
        val recents = AppConfigStore.getRecentUids(this)
        if (recents.isEmpty()) {
            binding.recentScroll.visibility = View.GONE
            return
        }
        binding.recentScroll.visibility = View.VISIBLE
        binding.recentUidRow.removeAllViews()
        recents.forEach { uid ->
            val chip = TextView(this).apply {
                text = uid
                textSize = 10.5f
                setTypeface(android.graphics.Typeface.MONOSPACE, android.graphics.Typeface.NORMAL)
                setTextColor(ContextCompat.getColor(this@MainActivity, R.color.text_secondary))
                setBackgroundResource(R.drawable.bg_chip_idle)
                setPadding(24, 10, 24, 10)
                val lp = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                )
                lp.marginEnd = 12
                layoutParams = lp
                setOnClickListener {
                    binding.etUid.setText(uid)
                    binding.etUid.setSelection(uid.length)
                }
            }
            binding.recentUidRow.addView(chip)
        }
    }

    private fun fetchAccountInfoDirect() {
        val uidStr = binding.etUid.text?.toString()?.trim().orEmpty()
        val uidLong = uidStr.toLongOrNull()
        if (uidLong == null || uidStr.length < 5) {
            Toast.makeText(this, "Enter valid UID first", Toast.LENGTH_SHORT).show()
            return
        }
        checkingInfo = true
        binding.btnCheckInfo.text = "..."
        VisitStateBus.log("INFO", "Direct probe for UID $uidStr (${selectedRegion.code})...")

        lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) {
                var tokens = LocalVaultStore.loadTokensForVisit(applicationContext, selectedRegion.code)
                if (tokens.isEmpty()) {
                    val regToLogin = if (selectedRegion.code == "AUTO") {
                        LocalVaultStore.SUPPORTED_REGIONS.firstOrNull {
                            LocalVaultStore.loadRegionAccounts(applicationContext, it).isNotEmpty()
                        } ?: "BD"
                    } else {
                        LocalVaultStore.normalizeRegion(selectedRegion.code)
                    }
                    val accs = LocalVaultStore.loadRegionAccounts(applicationContext, regToLogin)
                    if (accs.isNotEmpty()) {
                        val (tok, _) = DirectOb56Engine.loginSingleAccount(accs.first())
                        if (tok != null) {
                            LocalVaultStore.saveRegionTokens(applicationContext, regToLogin, listOf(tok), merge = true)
                            tokens = listOf(tok)
                        }
                    }
                }
                if (tokens.isEmpty()) {
                    return@withContext Pair<PlayerProfile?, String>(null, "No accounts/tokens loaded. Add in ADMIN.")
                }
                val probe = DirectOb56Engine.probeTarget(uidLong, tokens, selectedRegion.code)
                if (probe.ok && probe.profile != null) {
                    Pair(probe.profile, "OK")
                } else {
                    Pair(null, probe.errorSummary)
                }
            }

            checkingInfo = false
            binding.btnCheckInfo.text = "INFO"

            val prof = result.first
            if (prof != null) {
                VisitStateBus.update { it.copy(profile = prof) }
                AppConfigStore.addRecentUid(this@MainActivity, uidStr)
                renderRecentUids()
                VisitStateBus.log("OK", "INFO: ${prof.nickname} | REG:${prof.region} | LV:${prof.level} | LIKES:${formatNum(prof.likes)}")
            } else {
                VisitStateBus.log("ERR", "INFO FAIL: ${result.second}")
            }
        }
    }

    private fun startVisitWithJustInTimePermission(uid: String, region: String, target: Int) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS)
            != PackageManager.PERMISSION_GRANTED
        ) {
            pendingUid = uid
            pendingRegion = region
            pendingTarget = target
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            return
        }
        launchVisitService(uid, region, target)
    }

    private fun launchVisitService(uid: String, region: String, target: Int) {
        val startIntent = Intent(this, VisitForegroundService::class.java).apply {
            action = VisitForegroundService.ACTION_START
            putExtra(VisitForegroundService.EXTRA_UID, uid)
            putExtra(VisitForegroundService.EXTRA_REGION, region)
            putExtra(VisitForegroundService.EXTRA_TARGET, target)
            putExtra(VisitForegroundService.EXTRA_DELAY, selectedDelay)
        }
        ContextCompat.startForegroundService(this, startIntent)
    }

    private fun openRegionPicker() {
        val dialog = BottomSheetDialog(this)
        val sheetView = LayoutInflater.from(this).inflate(R.layout.sheet_region_picker, null)
        val listContainer = sheetView.findViewById<LinearLayout>(R.id.regionListContainer)

        RegionCatalog.items.forEach { item ->
            val row = LayoutInflater.from(this).inflate(R.layout.item_region_row, listContainer, false)
            val tvFlag = row.findViewById<TextView>(R.id.tvRowFlag)
            val tvName = row.findViewById<TextView>(R.id.tvRowName)
            val tvCode = row.findViewById<TextView>(R.id.tvRowCode)

            tvFlag.text = item.flag
            tvName.text = item.name
            tvCode.text = item.code

            if (item.code == selectedRegion.code) {
                row.setBackgroundResource(R.drawable.bg_chip_selected)
            }

            row.setOnClickListener {
                selectedRegion = item
                binding.tvSelectedFlag.text = item.flag
                binding.tvSelectedRegion.text = item.code
                dialog.dismiss()
            }
            listContainer.addView(row)
        }

        dialog.setContentView(sheetView)
        dialog.window?.findViewById<View>(com.google.android.material.R.id.design_bottom_sheet)
            ?.setBackgroundColor(android.graphics.Color.TRANSPARENT)
        dialog.show()
    }

    private fun observeEngineState() {
        lifecycleScope.launch {
            VisitStateBus.state.collect { state ->
                renderState(state)
            }
        }
    }

    private fun renderState(s: VisitUiState) {
        isRunning = s.running
        binding.tvStatusPill.text = s.statusText

        val pillColor = when {
            s.running -> R.color.accent_green
            s.statusText == "FAILED" -> R.color.accent_red
            else -> R.color.accent_cyan
        }
        binding.tvStatusPill.setTextColor(ContextCompat.getColor(this, pillColor))

        binding.btnAction.text = if (s.running) "STOP VISIT" else "START VISIT"
        binding.btnAction.setBackgroundResource(if (s.running) R.drawable.bg_btn_stop else R.drawable.bg_btn_primary)

        val target = if (s.target > 0) s.target else selectedCount
        val pct = if (target > 0) ((s.sent.toLong() * 100L) / target.toLong()).toInt().coerceIn(0, 100) else 0
        val prog = if (target > 0) ((s.sent.toLong() * 1000L) / target.toLong()).toInt().coerceIn(0, 1000) else 0

        binding.tvPlayerName.text = if (s.error.isNotEmpty()) s.error else s.nickname
        binding.tvPercent.text = "$pct%"
        binding.tvVisitCounter.text = "${formatNum(s.sent)} / ${formatNum(target)}"
        binding.tvMetaSpeed.text = "${String.format(Locale.US, "%.0f", s.speedPerSec)}/s"
        binding.tvMetaEta.text = if (s.running && s.etaSec > 0) "ETA ${formatEta(s.etaSec)}" else "ETA --"
        binding.tvMetaState.text = if (s.running) "BG ACTIVE" else "DIRECT READY"

        ObjectAnimator.ofInt(binding.progressBar, "progress", binding.progressBar.progress, prog).apply {
            duration = 280L
            interpolator = DecelerateInterpolator()
            start()
        }

        renderProfileCard(s.profile)
        renderLogs(s.logs)
    }

    private fun renderProfileCard(p: PlayerProfile?) {
        if (p == null) {
            binding.cardAccountInfo.visibility = View.GONE
            return
        }
        binding.cardAccountInfo.visibility = View.VISIBLE
        binding.tvInfoNick.text = p.nickname.ifBlank { "UID ${p.uid}" }
        binding.tvInfoRegion.text = p.region.ifBlank { "AUTO" }
        val clanPart = if (p.clan.isNotBlank()) "  •  CLAN: ${p.clan}" else ""
        binding.tvInfoSub.text = "UID: ${p.uid}$clanPart"
        binding.tvInfoLevel.text = if (p.level > 0) p.level.toString() else "--"
        binding.tvInfoLikes.text = if (p.likes > 0) formatNum(p.likes) else "--"
        binding.tvInfoExp.text = if (p.exp > 0) formatCompact(p.exp) else "--"
    }

    private fun renderLogs(logs: List<LogLine>) {
        if (logs.isEmpty()) {
            binding.tvLiveLogs.text = "Ready."
            return
        }
        val sb = SpannableStringBuilder()
        val cInfo = ContextCompat.getColor(this, R.color.accent_cyan)
        val cOk = ContextCompat.getColor(this, R.color.accent_green)
        val cWarn = ContextCompat.getColor(this, R.color.accent_amber)
        val cErr = ContextCompat.getColor(this, R.color.accent_red)
        val cTime = ContextCompat.getColor(this, R.color.text_muted)

        logs.forEachIndexed { idx, line ->
            val tStart = sb.length
            sb.append("[${line.time}] ")
            sb.setSpan(ForegroundColorSpan(cTime), tStart, sb.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)

            val mStart = sb.length
            sb.append(line.text)
            val color = when (line.level) {
                "OK" -> cOk
                "WARN" -> cWarn
                "ERR" -> cErr
                else -> cInfo
            }
            sb.setSpan(ForegroundColorSpan(color), mStart, sb.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
            if (idx < logs.lastIndex) sb.append("
")
        }
        binding.tvLiveLogs.text = sb
        binding.logsScroll.post { binding.logsScroll.fullScroll(View.FOCUS_DOWN) }
    }

    private fun animateEntrance() {
        binding.mainRoot.alpha = 0f
        binding.mainRoot.translationY = 22f
        binding.mainRoot.animate()
            .alpha(1f)
            .translationY(0f)
            .setDuration(280L)
            .setInterpolator(DecelerateInterpolator())
            .start()
    }

    private fun formatEta(sec: Int): String {
        val m = sec / 60
        val s = sec % 60
        return String.format(Locale.US, "%02d:%02d", m, s)
    }

    private fun formatCompact(v: Int): String {
        return when {
            v >= 1_000_000 -> String.format(Locale.US, "%.1fM", v / 1_000_000f)
            v >= 1_000 -> String.format(Locale.US, "%.1fK", v / 1_000f)
            else -> v.toString()
        }
    }

    private fun formatNum(v: Int): String = NumberFormat.getNumberInstance(Locale.US).format(v)
}
