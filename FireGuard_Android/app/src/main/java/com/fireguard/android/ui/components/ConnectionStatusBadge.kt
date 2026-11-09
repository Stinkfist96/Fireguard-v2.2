package com.fireguard.android.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.unit.dp
import com.fireguard.android.core.model.TunnelState
import com.fireguard.android.ui.theme.StatusConnected
import com.fireguard.android.ui.theme.StatusConnecting
import com.fireguard.android.ui.theme.StatusDisconnected
import com.fireguard.android.ui.theme.StatusError

@Composable
fun ConnectionStatusBadge(
    state: TunnelState,
    modifier: Modifier = Modifier
) {
    val (color, text) = when (state) {
        is TunnelState.Connected -> StatusConnected to "Connected"
        is TunnelState.Connecting -> StatusConnecting to "Connecting…"
        is TunnelState.Disconnecting -> StatusConnecting to "Disconnecting…"
        is TunnelState.Error -> StatusError to "Error"
        is TunnelState.Disconnected -> StatusDisconnected to "Disconnected"
    }

    Box(
        modifier = modifier
            .clip(RoundedCornerShape(16.dp))
            .background(color.copy(alpha = 0.12f))
            .padding(horizontal = 12.dp, vertical = 6.dp),
        contentAlignment = Alignment.Center
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                modifier = Modifier
                    .size(8.dp)
                    .clip(CircleShape)
                    .background(color)
            )
            Spacer(modifier = Modifier.width(8.dp))
            Text(
                text = text,
                style = MaterialTheme.typography.labelSmall,
                color = color
            )
        }
    }
}
