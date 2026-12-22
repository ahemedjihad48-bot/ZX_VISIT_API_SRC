package com.zx.visit.ui

import android.net.Uri
import android.os.Bundle
import android.provider.OpenableColumns
import android.view.LayoutInflater
import android.view.View
import android.view.WindowManager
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
import com.zx.visit.databinding.ActivityAdminPanelBinding
import com.zx.visit.engine.DirectOb56Engine
import com.zx.visit.engine.LocalVaultStore
import com.zx.visit.model.RegionCatalog
import com.zx.visit.model.RegionItem
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import okhttp3.Request
import java.util.Locale

class AdminPanelActivity : AppCompatActivity() {

    private lateinit var binding: ActivityAdminPanelBinding
    private var selectedRegion: RegionItem = RegionCatalog.serverRegions.first()
    private var replaceMode: Boolean = false
    private var loadedFileText: String = ""
    private var busy: Boolean = false

    private val filePickerLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        if (uri != null) {
            loadPickedFile(uri)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        NativeShield.enforce(applicationContext)

        binding = ActivityAdminPanelBinding.inflate(layoutInflater)
        setContentView(binding.root)

        setupLockScreen()
        setupTabs()
        setupAdminControls()
        populateSettingsFields()
    }

    private fun setupLockScreen() {
        binding.btnCloseLock.setOnClickListener { finish() }
        binding.btnBackMain.setOnClickListener { finish() }

        binding.btnUnlock.setOnClickListener {
            val entered = binding.etAdminPass.text?.toString()?.trim().orEmpty()
            if (entered.isEmpty()) {
                showLockError("PASSWORD REQUIRED")
                return@setOnClickListener
            }
            if (!AppConfigStore.verifyAdminPassword(this, entered)) {
                showLockError("WRONG PASSWORD")
                return@setOnClickListener
            }
            binding.tvLockError.visibility = View.GONE
            openPanelSmooth()
            renderLocalStats()
        }
    }

    private fun showLockError(msg: String) {
        binding.tvLockError.text = msg
        binding.tvLockError.visibility = View.VISIBLE
    }

    private fun openPanelSmooth() {
        binding.lockScreen.visibility = View.GONE
        binding.adminContent.alpha = 0f
        binding.adminContent.translationY = 20f
        binding.adminContent.visibility = View.VISIBLE
        binding.adminContent.animate()
            .alpha(1f)
            .translationY(0f)
            .setDuration(280L)
            .setInterpolator(DecelerateInterpolator())
            .start()
    }

    private fun setupTabs() {
        val tabs = listOf(binding.tabAccounts, binding.tabSettings, binding.tabSecurity)
        val panes = listOf(binding.paneAccounts, binding.paneSettings, binding.paneSecurity)

        fun selectTab(index: Int) {
            tabs.forEachIndexed { i, tv ->
                val active = i == index
                tv.setBackgroundResource(if (active) R.drawable.bg_chip_selected else R.drawable.bg_chip_idle)
                tv.setTextColor(
                    ContextCompat.getColor(
                        this,
                        if (active) R.color.accent_gold else R.color.text_secondary
                    )
                )
            }
            panes.forEachIndexed { i, pane ->
                pane.visibility = if (i == index) View.VISIBLE else View.GONE
            }
        }

        binding.tabAccounts.setOnClickListener { selectTab(0) }
        binding.tabSettings.setOnClickListener { selectTab(1) }
        binding.tabSecurity.setOnClickListener { selectTab(2) }
    }

    private fun populateSettingsFields() {
        val cfg = AppConfigStore.load(this)
        binding.etCfgChannelUrl.setText(cfg.channelUrl)
        binding.etCfgChannelHandle.setText(cfg.channelHandle)
        binding.etCfgMaxVisits.setText(cfg.maxVisits.toString())
        binding.etCfgDelay.setText(cfg.defaultDelay.toString())
        binding.etCfgConcurrency.setText(cfg.defaultConcurrency.toString())
        binding.etCfgNotice.setText(cfg.notice)
        binding.swMaintenance.isChecked = cfg.maintenance
        binding.etCfgMaintMsg.setText(cfg.maintenanceMsg)
    }

    private fun setupAdminControls() {
        binding.btnAdminRegion.setOnClickListener { openServerRegionPicker() }
        binding.chipModeAppend.setOnClickListener { setMode(false) }
        binding.chipModeReplace.setOnClickListener { setMode(true) }

        binding.btnPickTxt.setOnClickListener {
            filePickerLauncher.launch(arrayOf("text/plain", "application/json", "text/*", "*/*"))
        }

        binding.btnUploadAccounts.setOnClickListener {
            if (!busy) saveAndLoginAccounts()
        }

        binding.btnSyncTokens.setOnClickListener {
            if (!busy) refreshRegionTokens(force = true)
        }

        binding.btnClearRegion.setOnClickListener {
            if (!busy) {
                LocalVaultStore.clearRegion(this, selectedRegion.code)
                renderLocalStats()
                setLog("[${selectedRegion.code}] Cleared all local accounts & tokens.", false)
            }
        }

        binding.btnSaveSettings.setOnClickListener {
            if (!busy) saveAllSettings()
        }

        binding.btnChangePass.setOnClickListener {
            if (!busy) updateAdminPassword()
        }

        binding.btnPingServer.setOnClickListener {
            if (!busy) pingGarenaDirect()
        }
    }

    private fun setMode(replace: Boolean) {
        replaceMode = replace
        binding.chipModeAppend.setBackgroundResource(if (!replace) R.drawable.bg_chip_selected else R.drawable.bg_chip_idle)
        binding.chipModeReplace.setBackgroundResource(if (replace) R.drawable.bg_chip_selected else R.drawable.bg_chip_idle)
        binding.chipModeAppend.setTextColor(
            ContextCompat.getColor(this, if (!replace) R.color.text_primary else R.color.text_secondary)
        )
        binding.chipModeReplace.setTextColor(
            ContextCompat.getColor(this, if (replace) R.color.text_primary else R.color.text_secondary)
        )
    }

    private fun openServerRegionPicker() {
        val dialog = BottomSheetDialog(this)
        val sheetView = LayoutInflater.from(this).inflate(R.layout.sheet_region_picker, null)
        val listContainer = sheetView.findViewById<LinearLayout>(R.id.regionListContainer)

        RegionCatalog.serverRegions.forEach { item ->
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
                binding.tvAdminFlag.text = item.flag
                binding.tvAdminRegionName.text = item.name.uppercase(Locale.US)
                binding.tvAdminRegionCode.text = "${item.code} ▾"
                dialog.dismiss()
            }
            listContainer.addView(row)
        }

        dialog.setContentView(sheetView)
        dialog.window?.findViewById<View>(com.google.android.material.R.id.design_bottom_sheet)
            ?.setBackgroundColor(android.graphics.Color.TRANSPARENT)
        dialog.show()
    }

    private fun loadPickedFile(uri: Uri) {
        try {
            val fileName = resolveFileName(uri)
            val text = contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() }.orEmpty()
            loadedFileText = text
            val tokCount = LocalVaultStore.parseImportedTokensJson(text, selectedRegion.code).size
            val accCount = LocalVaultStore.parseAccountLines(text, selectedRegion.code).size
            binding.etAccountsInput.setText(if (text.length <= 25000) text else text.take(25000))
            binding.tvFileBadge.text = if (tokCount > 0) {
                "$fileName • $tokCount valid JWT tokens ready"
            } else {
                "$fileName • $accCount accounts ready"
            }
            binding.tvFileBadge.visibility = View.VISIBLE
        } catch (_: Exception) {
            Toast.makeText(this, "Could not read file", Toast.LENGTH_SHORT).show()
        }
    }

    private fun resolveFileName(uri: Uri): String {
        var name = "account.txt"
        contentResolver.query(uri, null, null, null, null)?.use { cursor ->
            val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
            if (idx >= 0 && cursor.moveToFirst()) {
                name = cursor.getString(idx) ?: name
            }
        }
        return name
    }

    private fun saveAndLoginAccounts() {
        val raw = if (loadedFileText.isNotBlank()) loadedFileText else binding.etAccountsInput.text?.toString()?.trim().orEmpty()
        if (raw.isBlank()) {
            Toast.makeText(this, "Select account.txt or paste uid:pass", Toast.LENGTH_SHORT).show()
            return
        }

        val importedTokens = LocalVaultStore.parseImportedTokensJson(raw, selectedRegion.code)
        if (importedTokens.isNotEmpty()) {
            val savedTok = LocalVaultStore.saveRegionTokens(this, selectedRegion.code, importedTokens, merge = !replaceMode)
            loadedFileText = ""
            binding.etAccountsInput.setText("")
            binding.tvFileBadge.visibility = View.GONE
            renderLocalStats()
            setLog("[${selectedRegion.code}] Imported $savedTok valid JWT tokens directly.", false)
            return
        }

        val parsedAccounts = LocalVaultStore.parseAccountLines(raw, selectedRegion.code)
        if (parsedAccounts.isEmpty()) {
            Toast.makeText(this, "No valid uid:pass lines found", Toast.LENGTH_SHORT).show()
            return
        }

        val totalAcc = LocalVaultStore.saveRegionAccounts(this, selectedRegion.code, parsedAccounts, replace = replaceMode)
        loadedFileText = ""
        binding.etAccountsInput.setText("")
        binding.tvFileBadge.visibility = View.GONE
        renderLocalStats()
        setLog("[${selectedRegion.code}] Saved $totalAcc accounts. Logging in directly...", false)
        refreshRegionTokens(force = false)
    }

    private fun refreshRegionTokens(force: Boolean) {
        val reg = selectedRegion.code
        setBusy(true, "LOGIN $reg...")
        lifecycleScope.launch {
            val summary = DirectOb56Engine.refreshRegionTokens(
                context = applicationContext,
                region = reg,
                force = force,
                concurrency = 8
            ) { done, total, ok, fail ->
                runOnUiThread {
                    binding.btnUploadAccounts.text = "LOGIN $done/$total (OK:$ok)"
                    setLog("[$reg] Logging in $done/$total • OK:$ok FAIL:$fail", false)
                }
            }
            setBusy(false, "SAVE & LOGIN REGION")
            renderLocalStats()
            val errPart = if (summary.lastError.isNotBlank() && summary.valid == 0) " • ${summary.lastError}" else ""
            setLog("[$reg] Ready JWT: ${summary.valid}/${summary.loaded} | Failed: ${summary.failed}$errPart", summary.valid == 0)
        }
    }

    private fun saveAllSettings() {
        val chUrl = binding.etCfgChannelUrl.text?.toString()?.trim().orEmpty()
        val chHandle = binding.etCfgChannelHandle.text?.toString()?.trim().orEmpty()
        val maxV = binding.etCfgMaxVisits.text?.toString()?.trim()?.toIntOrNull()?.coerceIn(1000, 100000) ?: 100000
        val delayV = binding.etCfgDelay.text?.toString()?.trim()?.toFloatOrNull()?.coerceIn(0.05f, 3.0f) ?: 0.35f
        val workersV = binding.etCfgConcurrency.text?.toString()?.trim()?.toIntOrNull()?.coerceIn(10, 300) ?: 120
        val noticeV = binding.etCfgNotice.text?.toString()?.trim().orEmpty()
        val maintV = binding.swMaintenance.isChecked
        val maintMsg = binding.etCfgMaintMsg.text?.toString()?.trim().orEmpty()

        AppConfigStore.saveSettings(
            context = this,
            channelUrl = chUrl,
            channelHandle = chHandle,
            maxVisits = maxV,
            defaultDelay = delayV,
            defaultConcurrency = workersV,
            maintenance = maintV,
            maintenanceMsg = maintMsg,
            notice = noticeV
        )
        setLog("Settings saved • Max:$maxV Delay:${delayV}s Workers:$workersV", false)
    }

    private fun updateAdminPassword() {
        val newPass = binding.etNewAdminPass.text?.toString()?.trim().orEmpty()
        if (newPass.length < 6) {
            Toast.makeText(this, "Min 6 characters required", Toast.LENGTH_SHORT).show()
            return
        }
        AppConfigStore.updateAdminPassword(this, newPass)
        binding.etNewAdminPass.setText("")
        setLog("Admin password updated locally.", false)
    }

    private fun pingGarenaDirect() {
        setBusy(true, "TESTING...")
        lifecycleScope.launch {
            val t0 = System.currentTimeMillis()
            val status = withContext(Dispatchers.IO) {
                try {
                    val req = Request.Builder()
                        .url("https://version.ggwhitehawk.com/live/ver.php?version=1.135.3&lang=en&device=android&channel=android&appstore=googleplay&region=BD")
                        .get()
                        .build()
                    DirectOb56Engine.httpClient.newCall(req).execute().use { r ->
                        Pair(r.code, r.isSuccessful)
                    }
                } catch (_: Exception) {
                    Pair(0, false)
                }
            }
            val ms = System.currentTimeMillis() - t0
            setBusy(false, "SAVE & LOGIN REGION")
            if (status.second) {
                setLog("GARENA DIRECT ONLINE (${ms}ms) • HTTP ${status.first}", false)
            } else {
                setLog("CONNECTION ERROR (${ms}ms) • HTTP ${status.first}", true)
            }
        }
    }

    private fun renderLocalStats() {
        val counts = LocalVaultStore.getRegionCounts(this)
        val totalAcc = counts.values.sumOf { it.first }
        val totalTok = counts.values.sumOf { it.second }
        binding.tvStorageBadge.text = "DIRECT ENGINE • ACC:$totalAcc • JWT:$totalTok"

        binding.statsChipsRow.removeAllViews()
        RegionCatalog.serverRegions.forEach { item ->
            val pair = counts[item.code] ?: Pair(0, 0)
            val acc = pair.first
            val tok = pair.second
            val chip = TextView(this).apply {
                text = "${item.flag} ${item.code}  $acc/$tok"
                textSize = 11f
                setTypeface(android.graphics.Typeface.MONOSPACE, android.graphics.Typeface.BOLD)
                setTextColor(
                    ContextCompat.getColor(
                        this@AdminPanelActivity,
                        if (tok > 0 || acc > 0) R.color.text_primary else R.color.text_muted
                    )
                )
                setBackgroundResource(if (tok > 0) R.drawable.bg_chip_selected else R.drawable.bg_chip_idle)
                setPadding(26, 14, 26, 14)
                val lp = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                )
                lp.marginEnd = 14
                layoutParams = lp
                setOnClickListener {
                    selectedRegion = item
                    binding.tvAdminFlag.text = item.flag
                    binding.tvAdminRegionName.text = item.name.uppercase(Locale.US)
                    binding.tvAdminRegionCode.text = "${item.code} ▾"
                }
            }
            binding.statsChipsRow.addView(chip)
        }
    }

    private fun setLog(msg: String, isError: Boolean) {
        binding.tvAdminLog.setTextColor(
            ContextCompat.getColor(this, if (isError) R.color.accent_red else R.color.accent_green)
        )
        binding.tvAdminLog.text = msg
    }

    private fun setBusy(isBusy: Boolean, label: String) {
        busy = isBusy
        binding.btnUploadAccounts.isEnabled = !isBusy
        binding.btnSyncTokens.isEnabled = !isBusy
        binding.btnClearRegion.isEnabled = !isBusy
        binding.btnSaveSettings.isEnabled = !isBusy
        binding.btnChangePass.isEnabled = !isBusy
        binding.btnPingServer.isEnabled = !isBusy
        binding.btnUploadAccounts.text = label
    }
}
