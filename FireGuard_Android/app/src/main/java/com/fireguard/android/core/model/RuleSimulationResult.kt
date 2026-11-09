package com.fireguard.android.core.model

data class RuleSimulationResult(
    val target: String,
    val action: Action,
    val matchedRule: String,
    val explanation: String
) {
    enum class Action {
        DIRECT,
        TUNNEL,
        BLOCK
    }
}
