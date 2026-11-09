package com.fireguard.android.ui.screens.traffic

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.fireguard.android.core.model.ConnectionLog
import com.fireguard.android.core.network.TrafficStatsTracker
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn

class LiveTrafficViewModel : ViewModel() {

    private val _filter = MutableStateFlow(TrafficFilter.ALL)
    val filter: StateFlow<TrafficFilter> = _filter.asStateFlow()

    val connections: StateFlow<List<ConnectionLog>> = TrafficStatsTracker.logs
        .combine(_filter) { logs, filter ->
            when (filter) {
                TrafficFilter.ALL -> logs
                TrafficFilter.TUNNEL -> logs.filter { it.outbound == "wireguard" || it.outbound == "wireguard-out" }
                TrafficFilter.DIRECT -> logs.filter { it.outbound == "direct" }
            }
        }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    fun setFilter(filter: TrafficFilter) {
        _filter.value = filter
    }

    fun clearLogs() {
        TrafficStatsTracker.clear()
    }

    enum class TrafficFilter {
        ALL,
        TUNNEL,
        DIRECT
    }
}
