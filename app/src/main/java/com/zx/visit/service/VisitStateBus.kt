package com.zx.visit.service

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

data class LogLine(
    val time: String,
    val level: String,
    val text: String
)

data class PlayerProfile(
    val uid: String = "",
    val nickname: String = "",
    val region: String = "",
    val level: Int = 0,
    val exp: Int = 0,
    val likes: Int = 0,
    val clan: String = "",
    val badges: Int = 0
)

data class VisitUiState(
    val running: Boolean = false,
    val uid: String = "",
    val region: String = "AUTO",
    val nickname: String = "IDLE",
    val level: Int = 0,
    val sent: Int = 0,
    val target: Int = 10000,
    val speedPerSec: Float = 0f,
    val etaSec: Int = 0,
    val statusText: String = "READY",
    val error: String = "",
    val profile: PlayerProfile? = null,
    val logs: List<LogLine> = emptyList()
)

object VisitStateBus {
    private const val MAX_LOGS = 120
    private val timeFmt = SimpleDateFormat("HH:mm:ss", Locale.US)
    private val _state = MutableStateFlow(VisitUiState())
    val state: StateFlow<VisitUiState> = _state

    @Synchronized
    fun update(transform: (VisitUiState) -> VisitUiState) {
        _state.value = transform(_state.value)
    }

    @Synchronized
    fun log(level: String, message: String) {
        val ts = timeFmt.format(Date())
        val entry = LogLine(ts, level, message)
        val cur = _state.value.logs
        val next = if (cur.size >= MAX_LOGS) cur.drop(1) + entry else cur + entry
        _state.value = _state.value.copy(logs = next)
    }

    @Synchronized
    fun clearLogs() {
        _state.value = _state.value.copy(logs = emptyList())
    }
}
