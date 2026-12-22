package com.zx.visit.ui

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.view.animation.DecelerateInterpolator
import androidx.appcompat.app.AppCompatActivity
import com.zx.visit.core.AppConfigStore
import com.zx.visit.core.NativeShield
import com.zx.visit.databinding.ActivityChannelGateBinding

class ChannelGateActivity : AppCompatActivity() {

    private lateinit var binding: ActivityChannelGateBinding

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        NativeShield.enforce(applicationContext)

        binding = ActivityChannelGateBinding.inflate(layoutInflater)
        setContentView(binding.root)

        val cfg = AppConfigStore.load(this)
        binding.tvChannelHandle.text = cfg.channelHandle

        playFastIntro()

        binding.btnJoinChannel.setOnClickListener {
            it.animate().scaleX(0.96f).scaleY(0.96f).setDuration(75).withEndAction {
                it.animate().scaleX(1f).scaleY(1f).setDuration(75).start()
            }.start()
            val latest = AppConfigStore.load(this)
            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(latest.channelUrl)))
        }

        binding.btnStart.setOnClickListener {
            it.animate().scaleX(0.96f).scaleY(0.96f).setDuration(75).withEndAction {
                it.animate().scaleX(1f).scaleY(1f).setDuration(75).start()
                goMainSmooth()
            }.start()
        }
    }

    private fun playFastIntro() {
        binding.gateContainer.alpha = 0f
        binding.gateContainer.translationY = 24f
        binding.glowOrb.alpha = 0f

        binding.glowOrb.animate()
            .alpha(1f)
            .setDuration(320L)
            .setInterpolator(DecelerateInterpolator())
            .start()

        binding.gateContainer.animate()
            .alpha(1f)
            .translationY(0f)
            .setDuration(280L)
            .setInterpolator(DecelerateInterpolator(1.6f))
            .start()
    }

    private fun goMainSmooth() {
        binding.gateContainer.animate()
            .alpha(0f)
            .translationY(-18f)
            .setDuration(180L)
            .withEndAction {
                startActivity(Intent(this, MainActivity::class.java))
                overridePendingTransition(android.R.anim.fade_in, android.R.anim.fade_out)
                finish()
            }
            .start()
    }
}
