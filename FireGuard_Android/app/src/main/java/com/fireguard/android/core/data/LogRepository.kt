package com.fireguard.android.core.data

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.ConcurrentLinkedDeque

data class LogEntry(
    val id: Long = System.nanoTime(),
    val timestamp: Long = System.currentTimeMillis(),
    val level: LogLevel = LogLevel.INFO,
    val tag: String,
    val message: String
) {
    val formattedTime: String
        get() = SimpleDateFormat("HH:mm:ss.SSS", Locale.US).format(Date(timestamp))

    override fun toString(): String = "[$formattedTime] [${level.name}] [$tag] $message"
}

enum class LogLevel {
    INFO,
    WARN,
    ERROR
}

/**
 * LogRepository: Stores system logs in an in-memory bounded circular buffer.
 */
object LogRepository {

    private const val MAX_LOGS = 300

    private val deque = ConcurrentLinkedDeque<LogEntry>()
    private val _logs = MutableStateFlow<List<LogEntry>>(emptyList())
    val logs: StateFlow<List<LogEntry>> = _logs.asStateFlow()

    init {
        log(LogLevel.INFO, "System", "FireGuard engine initialized")
    }

    fun log(level: LogLevel, tag: String, message: String) {
        val entry = LogEntry(level = level, tag = tag, message = message)
        deque.addFirst(entry)
        while (deque.size > MAX_LOGS) {
            deque.removeLast()
        }
        _logs.value = deque.toList()
    }

    fun info(tag: String, message: String) = log(LogLevel.INFO, tag, message)
    fun warn(tag: String, message: String) = log(LogLevel.WARN, tag, message)
    fun error(tag: String, message: String) = log(LogLevel.ERROR, tag, message)

    fun clear() {
        deque.clear()
        _logs.value = emptyList()
    }

    fun getExportText(): String {
        return deque.reversed().joinToString("\n") { it.toString() }
    }
}
