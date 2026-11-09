package com.fireguard.android.ui.components

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import com.fireguard.android.core.model.TunnelState
import com.fireguard.android.ui.theme.FireGuardRed
import com.fireguard.android.ui.theme.FireGuardRedContainerLight
import com.fireguard.android.ui.theme.StatusConnecting

@Composable
fun ShieldButton(
    state: TunnelState,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    val isConnected = state is TunnelState.Connected
    val isConnecting = state is TunnelState.Connecting || state is TunnelState.Disconnecting

    val infiniteTransition = rememberInfiniteTransition(label = "pulse")
    val pulseScale by infiniteTransition.animateFloat(
        initialValue = 1f,
        targetValue = if (isConnecting) 1.08f else 1f,
        animationSpec = infiniteRepeatable(
            animation = tween(900, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse
        ),
        label = "scale"
    )

    val buttonColor by animateColorAsState(
        targetValue = when {
            isConnected -> FireGuardRed
            isConnecting -> StatusConnecting
            else -> MaterialTheme.colorScheme.surfaceVariant
        },
        label = "bgColor"
    )

    val iconColor by animateColorAsState(
        targetValue = when {
            isConnected -> Color.White
            isConnecting -> Color.White
            else -> MaterialTheme.colorScheme.onSurfaceVariant
        },
        label = "iconColor"
    )

    val borderColor by animateColorAsState(
        targetValue = when {
            isConnected -> FireGuardRed.copy(alpha = 0.3f)
            isConnecting -> StatusConnecting.copy(alpha = 0.3f)
            else -> MaterialTheme.colorScheme.outline.copy(alpha = 0.4f)
        },
        label = "borderColor"
    )

    Box(
        contentAlignment = Alignment.Center,
        modifier = modifier.size(160.dp)
    ) {
        // Outer glowing halo when connected
        if (isConnected) {
            Surface(
                modifier = Modifier
                    .size(156.dp)
                    .scale(1.05f),
                shape = CircleShape,
                color = FireGuardRed.copy(alpha = 0.12f)
            ) {}
        }

        // Main button
        Surface(
            modifier = Modifier
                .size(136.dp)
                .scale(pulseScale)
                .clickable(
                    interactionSource = remember { MutableInteractionSource() },
                    indication = null,
                    onClick = onClick
                ),
            shape = CircleShape,
            color = buttonColor,
            border = BorderStroke(3.dp, borderColor),
            shadowElevation = if (isConnected) 8.dp else 2.dp
        ) {
            Box(
                contentAlignment = Alignment.Center,
                modifier = Modifier.fillMaxSize()
            ) {
                if (isConnecting) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(54.dp),
                        color = Color.White,
                        strokeWidth = 3.dp
                    )
                } else {
                    Icon(
                        imageVector = if (isConnected) Icons.Rounded.Shield else Icons.Rounded.PowerSettingsNew,
                        contentDescription = "Connect or Disconnect",
                        tint = iconColor,
                        modifier = Modifier.size(52.dp)
                    )
                }
            }
        }
    }
}
