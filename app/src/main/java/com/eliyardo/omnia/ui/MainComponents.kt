package com.eliyardo.omnia.ui

import android.content.Context
import android.widget.Toast
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.*
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.scaleOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.eliyardo.omnia.R
import com.eliyardo.omnia.profile.OvpnProfile
import com.eliyardo.omnia.settings.AppSettings
import com.eliyardo.omnia.tunnel.ProxyState
import com.eliyardo.omnia.tunnel.TunnelEngine
import com.eliyardo.omnia.tunnel.TunnelState
import com.eliyardo.omnia.ui.theme.LocalStatusConnectedGreen
import kotlinx.coroutines.delay
import java.util.Locale
import java.util.concurrent.TimeUnit
@Composable
fun ProfileCard(
    profile: OvpnProfile?,
    onImport: () -> Unit,
    onManage: () -> Unit,
    onEdit: () -> Unit
) {
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .border(
                width = 1.dp,
                color = MaterialTheme.colorScheme.outline,
                shape = RoundedCornerShape(16.dp)
            ),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            if (profile != null) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Box(
                        modifier = Modifier
                            .size(42.dp)
                            .clip(CircleShape)
                            .background(
                                if (profile.isCorrupted) MaterialTheme.colorScheme.errorContainer
                                else MaterialTheme.colorScheme.surfaceVariant
                            ),
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(
                            if (profile.isCorrupted) Icons.Default.ErrorOutline else Icons.Default.Shield,
                            contentDescription = null,
                            tint = if (profile.isCorrupted) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface,
                            modifier = Modifier.size(22.dp)
                        )
                    }

                    Spacer(modifier = Modifier.width(12.dp))

                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = profile.name,
                            style = MaterialTheme.typography.bodyLarge,
                            fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.onSurface,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Spacer(modifier = Modifier.height(4.dp))
                        Text(
                            text = if (profile.isCorrupted) {
                                profile.decryptionError ?: "Corrupted profile — please delete and re-import"
                            } else {
                                "${profile.remoteHost}:${profile.remotePort}"
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = if (profile.isCorrupted) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }

                    if (!profile.isCorrupted) {
                        IconButton(
                            onClick = onEdit,
                            modifier = Modifier.size(38.dp)
                        ) {
                            Icon(
                                Icons.Default.Edit,
                                contentDescription = "Edit Profile",
                                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.size(20.dp)
                            )
                        }

                        Spacer(modifier = Modifier.width(2.dp))
                    }

                    IconButton(
                        onClick = onManage,
                        modifier = Modifier.size(38.dp)
                    ) {
                        Icon(
                            Icons.Default.SwapHoriz,
                            contentDescription = "Switch Profile",
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.size(22.dp)
                        )
                    }
                }
            } else {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Box(
                        modifier = Modifier
                            .size(42.dp)
                            .clip(CircleShape)
                            .background(MaterialTheme.colorScheme.surfaceVariant),
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(
                            Icons.Default.FileOpen,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.size(22.dp)
                        )
                    }
                    Spacer(modifier = Modifier.width(12.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "No Profile Selected",
                            style = MaterialTheme.typography.bodyLarge,
                            fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        Text(
                            text = "Import an OpenVPN configuration (.ovpn) to start",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }

            Spacer(modifier = Modifier.height(14.dp))

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                OutlinedButton(
                    onClick = onImport,
                    modifier = Modifier.weight(1f),
                    shape = RoundedCornerShape(10.dp),
                    border = androidx.compose.foundation.BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
                    colors = ButtonDefaults.outlinedButtonColors(
                        contentColor = MaterialTheme.colorScheme.onSurface
                    )
                ) {
                    Icon(
                        Icons.Default.Add,
                        contentDescription = null,
                        modifier = Modifier.size(16.dp)
                    )
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("Import .ovpn", style = MaterialTheme.typography.labelMedium)
                }

                if (profile != null) {
                    OutlinedButton(
                        onClick = onManage,
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(10.dp),
                        border = androidx.compose.foundation.BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
                        colors = ButtonDefaults.outlinedButtonColors(
                            contentColor = MaterialTheme.colorScheme.onSurface
                        )
                    ) {
                        Icon(
                            Icons.Default.Layers,
                            contentDescription = null,
                            modifier = Modifier.size(16.dp)
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("All Profiles", style = MaterialTheme.typography.labelMedium)
                    }
                }
            }
        }
    }
}

@Composable
fun HeroPowerButton(
    tunnelState: TunnelState,
    hasProfile: Boolean,
    isProxyMode: Boolean = true,
    proxyState: ProxyState = ProxyState(),
    isDisconnectingExternal: Boolean = false,
    confirmOnDisconnect: Boolean = false,
    onConnect: () -> Unit,
    onDisconnect: () -> Unit
) {
    val connectedGreen = LocalStatusConnectedGreen.current
    val isConnected = tunnelState is TunnelState.Connected
    val isPaused = tunnelState is TunnelState.Paused
    val isConnecting = tunnelState is TunnelState.Connecting || tunnelState is TunnelState.Reconnecting
    val isError = tunnelState is TunnelState.Error

    val interactionSource = remember { MutableInteractionSource() }
    val isPressed by interactionSource.collectIsPressedAsState()

    var isDisconnectingUser by remember { mutableStateOf(false) }

    // When connection status transitions to Disconnected or Error, clear disconnecting flag
    LaunchedEffect(tunnelState) {
        if (tunnelState is TunnelState.Disconnected || tunnelState is TunnelState.Error) {
            isDisconnectingUser = false
        }
    }

    // Auto-timeout guard for disconnecting animation if teardown takes longer than 3.5 seconds
    LaunchedEffect(isDisconnectingUser) {
        if (isDisconnectingUser) {
            delay(3500)
            isDisconnectingUser = false
        }
    }

    val isDisconnecting = isDisconnectingUser || isDisconnectingExternal
    val isSpinning = isConnecting || isDisconnecting

    // Border and theme color transitions
    val targetBorderColor = when {
        isDisconnecting -> MaterialTheme.colorScheme.secondary.copy(alpha = 0.85f)
        isConnected -> connectedGreen
        isPaused -> MaterialTheme.colorScheme.tertiary
        isError -> MaterialTheme.colorScheme.error
        isConnecting -> MaterialTheme.colorScheme.tertiary
        else -> MaterialTheme.colorScheme.secondary.copy(alpha = 0.5f)
    }

    val borderColor by animateColorAsState(
        targetValue = targetBorderColor,
        animationSpec = tween(350, easing = FastOutSlowInEasing),
        label = "borderColor"
    )

    // Smooth spin animation active during connecting/disconnecting
    val infiniteTransition = rememberInfiniteTransition(label = "spin")
    val spinRotation by infiniteTransition.animateFloat(
        initialValue = 0f,
        targetValue = 360f,
        animationSpec = infiniteRepeatable(
            animation = tween(if (isDisconnecting) 800 else 1400, easing = LinearEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "spinRotation"
    )

    // Crossfade between stationary solid circle and spinning arcs
    val spinnerAlpha by animateFloatAsState(
        targetValue = if (isSpinning) 1f else 0f,
        animationSpec = tween(260, easing = FastOutSlowInEasing),
        label = "spinnerAlpha"
    )
    val solidCircleAlpha by animateFloatAsState(
        targetValue = if (isSpinning) 0f else 1f,
        animationSpec = tween(260, easing = FastOutSlowInEasing),
        label = "solidCircleAlpha"
    )

    // Sweep angle of perimeter arcs:
    // Disconnecting: 35° (short, fast unraveling)
    // Connecting: 95° (two balanced arcs with gaps)
    val targetSweep = if (isDisconnecting) 35f else 95f

    val arcSweep by animateFloatAsState(
        targetValue = targetSweep,
        animationSpec = tween(
            durationMillis = if (isDisconnecting) 200 else 350,
            easing = FastOutSlowInEasing
        ),
        label = "arcSweep"
    )

    // Subtle ambient breathing glow when connected
    val ambientGlowTransition = rememberInfiniteTransition(label = "ambientGlow")
    val ambientGlowAlpha by ambientGlowTransition.animateFloat(
        initialValue = 0.05f,
        targetValue = 0.16f,
        animationSpec = infiniteRepeatable(
            animation = tween(2000, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse
        ),
        label = "ambientGlowAlpha"
    )

    // Pulse wave ring on connect
    val connectPulseTransition = remember(isConnected) { Animatable(0f) }
    LaunchedEffect(isConnected) {
        if (isConnected) {
            connectPulseTransition.snapTo(0f)
            connectPulseTransition.animateTo(
                targetValue = 1f,
                animationSpec = tween(650, easing = FastOutSlowInEasing)
            )
        }
    }

    // Pulse dissipation & echo wave on disconnect
    var wasConnected by remember { mutableStateOf(false) }
    val disconnectPulseTransition = remember { Animatable(0f) }
    LaunchedEffect(tunnelState, isDisconnecting) {
        if (tunnelState is TunnelState.Connected) {
            wasConnected = true
        } else if (tunnelState is TunnelState.Disconnected && wasConnected) {
            wasConnected = false
            disconnectPulseTransition.snapTo(0f)
            disconnectPulseTransition.animateTo(
                targetValue = 1f,
                animationSpec = tween(750, easing = FastOutSlowInEasing)
            )
        } else if (tunnelState is TunnelState.Error) {
            wasConnected = false
        }
    }

    // Highly responsive button scale bounce (handles touch press + state transitions)
    val buttonScale by animateFloatAsState(
        targetValue = when {
            isPressed -> 0.93f
            isDisconnecting -> 0.95f
            isConnecting -> 0.98f
            else -> 1.0f
        },
        animationSpec = spring(
            dampingRatio = Spring.DampingRatioMediumBouncy,
            stiffness = Spring.StiffnessMediumLow
        ),
        label = "buttonScale"
    )

    val buttonSize = 186.dp

    Column(
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center
    ) {
        Box(
            contentAlignment = Alignment.Center,
            modifier = Modifier.size(buttonSize + 32.dp)
        ) {
            // 1. Ambient breathing halo when connected (smoothly fades out rather than instantly cutting off)
            val targetGlowAlpha = if (isConnected && !isDisconnecting) ambientGlowAlpha else 0f
            val animatedGlowAlpha by animateFloatAsState(
                targetValue = targetGlowAlpha,
                animationSpec = tween(380, easing = FastOutSlowInEasing),
                label = "animatedGlowAlpha"
            )
            if (animatedGlowAlpha > 0.001f) {
                androidx.compose.foundation.Canvas(modifier = Modifier.fillMaxSize()) {
                    drawCircle(
                        color = connectedGreen.copy(alpha = animatedGlowAlpha),
                        radius = (buttonSize.toPx() / 2f) + 10.dp.toPx() * (animatedGlowAlpha / 0.16f),
                        center = center
                    )
                }
            }

            // 2. Pulse wave ring on connect (Green expanding power wave)
            if (connectPulseTransition.value > 0f && connectPulseTransition.value < 1f) {
                androidx.compose.foundation.Canvas(modifier = Modifier.fillMaxSize()) {
                    val progress = connectPulseTransition.value
                    val alpha = (1f - progress).coerceIn(0f, 1f) * 0.45f
                    val stroke = 3.dp.toPx() * (1f - progress * 0.5f)
                    val radius = (buttonSize.toPx() / 2f) + (14.dp.toPx() * progress)

                    drawCircle(
                        color = connectedGreen.copy(alpha = alpha),
                        radius = radius,
                        center = center,
                        style = androidx.compose.ui.graphics.drawscope.Stroke(width = stroke)
                    )
                }
            }

            // 3. Pulse dissipation & implosion ring on disconnect (Polished shutdown FX)
            if (disconnectPulseTransition.value > 0f && disconnectPulseTransition.value < 1f) {
                val progress = disconnectPulseTransition.value
                val accentColor = MaterialTheme.colorScheme.secondary
                androidx.compose.foundation.Canvas(modifier = Modifier.fillMaxSize()) {
                    // Outward expanding dissipation ring
                    val outwardAlpha = ((1f - progress) * (1f - progress)).coerceIn(0f, 1f) * 0.38f
                    val outwardStroke = 3.5.dp.toPx() * (1f - progress * 0.6f)
                    val outwardRadius = (buttonSize.toPx() / 2f) + (18.dp.toPx() * progress)

                    drawCircle(
                        color = accentColor.copy(alpha = outwardAlpha),
                        radius = outwardRadius,
                        center = center,
                        style = androidx.compose.ui.graphics.drawscope.Stroke(width = outwardStroke)
                    )

                    // Inward contracting echo ring (imploding into perimeter)
                    val inwardProgress = 1f - progress
                    val inwardAlpha = (inwardProgress * 0.20f).coerceIn(0f, 1f)
                    val inwardRadius = (buttonSize.toPx() / 2f) + (8.dp.toPx() * inwardProgress)
                    val inwardStroke = 2.dp.toPx() * inwardProgress

                    drawCircle(
                        color = accentColor.copy(alpha = inwardAlpha),
                        radius = inwardRadius,
                        center = center,
                        style = androidx.compose.ui.graphics.drawscope.Stroke(width = inwardStroke)
                    )
                }
            }

            // Main interactive circular button
            Box(
                contentAlignment = Alignment.Center,
                modifier = Modifier
                    .size(buttonSize)
                    .graphicsLayer {
                        scaleX = buttonScale
                        scaleY = buttonScale
                    }
                    .clip(CircleShape)
                    .background(MaterialTheme.colorScheme.surface)
                    .clickable(
                        interactionSource = interactionSource,
                        indication = null
                    ) {
                        if (isConnected || isConnecting || isPaused) {
                            if (!confirmOnDisconnect || !isConnected) {
                                isDisconnectingUser = true
                            }
                            onDisconnect()
                        } else {
                            onConnect()
                        }
                    }
            ) {
                // Perimeter canvas drawing the border
                androidx.compose.foundation.Canvas(modifier = Modifier.fillMaxSize()) {
                    val strokeWidth = 3.5.dp.toPx()
                    val halfStroke = strokeWidth / 2f
                    val arcSize = androidx.compose.ui.geometry.Size(
                        size.width - strokeWidth,
                        size.height - strokeWidth
                    )
                    val topLeft = androidx.compose.ui.geometry.Offset(halfStroke, halfStroke)
                    val radius = (size.width - strokeWidth) / 2f

                    // 1. Stationary solid circle (for Connected, Disconnected, Error) - clean & seamless, no seam dots
                    if (solidCircleAlpha > 0.001f) {
                        drawCircle(
                            color = borderColor.copy(alpha = borderColor.alpha * solidCircleAlpha),
                            radius = radius,
                            center = center,
                            style = androidx.compose.ui.graphics.drawscope.Stroke(width = strokeWidth)
                        )
                    }

                    // 2. Dynamic spinning arcs (only active during Connecting or Disconnecting)
                    if (spinnerAlpha > 0.001f) {
                        // Faint background guide track
                        drawCircle(
                            color = borderColor.copy(alpha = 0.15f * spinnerAlpha),
                            radius = radius,
                            center = center,
                            style = androidx.compose.ui.graphics.drawscope.Stroke(width = strokeWidth)
                        )

                        val currentRotation = spinRotation

                        // Arc 1
                        drawArc(
                            color = borderColor.copy(alpha = borderColor.alpha * spinnerAlpha),
                            startAngle = currentRotation,
                            sweepAngle = arcSweep,
                            useCenter = false,
                            topLeft = topLeft,
                            size = arcSize,
                            style = androidx.compose.ui.graphics.drawscope.Stroke(
                                width = strokeWidth,
                                cap = androidx.compose.ui.graphics.StrokeCap.Round
                            )
                        )

                        // Arc 2 (opposite side)
                        drawArc(
                            color = borderColor.copy(alpha = borderColor.alpha * spinnerAlpha),
                            startAngle = currentRotation + 180f,
                            sweepAngle = arcSweep,
                            useCenter = false,
                            topLeft = topLeft,
                            size = arcSize,
                            style = androidx.compose.ui.graphics.drawscope.Stroke(
                                width = strokeWidth,
                                cap = androidx.compose.ui.graphics.StrokeCap.Round
                            )
                        )
                    }

                    // 3. Subtle inner aura when actively disconnecting
                    if (isDisconnecting) {
                        drawCircle(
                            color = borderColor.copy(alpha = 0.08f),
                            radius = radius - strokeWidth,
                            center = center
                        )
                    }
                }

                // Inner State Text with smooth transition
                AnimatedContent(
                    targetState = when {
                        isDisconnecting -> "DISCONNECTING"
                        isConnecting -> "CONNECTING"
                        isConnected -> "CONNECTED"
                        isPaused -> "PAUSED"
                        isError -> "RETRY"
                        else -> "CONNECT"
                    },
                    transitionSpec = {
                        (fadeIn(animationSpec = tween(200, delayMillis = 40)) +
                                scaleIn(initialScale = 0.90f, animationSpec = tween(200, delayMillis = 40)))
                            .togetherWith(
                                fadeOut(animationSpec = tween(140)) +
                                        scaleOut(targetScale = 1.05f, animationSpec = tween(140))
                            )
                    },
                    label = "buttonContent"
                ) { stateText ->
                    when (stateText) {
                        "CONNECTING", "DISCONNECTING" -> {
                            Text(
                                text = stateText,
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.ExtraBold,
                                letterSpacing = 1.3.sp,
                                color = borderColor,
                                textAlign = TextAlign.Center
                            )
                        }
                        "PAUSED" -> {
                            Text(
                                text = "PAUSED",
                                style = MaterialTheme.typography.titleLarge,
                                fontWeight = FontWeight.ExtraBold,
                                letterSpacing = 1.5.sp,
                                color = MaterialTheme.colorScheme.tertiary,
                                textAlign = TextAlign.Center
                            )
                        }
                        "CONNECTED" -> {
                            Text(
                                text = "CONNECTED",
                                style = MaterialTheme.typography.titleLarge,
                                fontWeight = FontWeight.ExtraBold,
                                letterSpacing = 1.5.sp,
                                color = connectedGreen,
                                textAlign = TextAlign.Center
                            )
                        }
                        "RETRY" -> {
                            Column(
                                horizontalAlignment = Alignment.CenterHorizontally,
                                verticalArrangement = Arrangement.Center
                            ) {
                                Icon(
                                    imageVector = Icons.Default.ErrorOutline,
                                    contentDescription = "Error",
                                    tint = MaterialTheme.colorScheme.error,
                                    modifier = Modifier.size(36.dp)
                                )
                                Spacer(modifier = Modifier.height(6.dp))
                                Text(
                                    text = "RETRY",
                                    style = MaterialTheme.typography.titleMedium,
                                    fontWeight = FontWeight.ExtraBold,
                                    letterSpacing = 1.2.sp,
                                    color = MaterialTheme.colorScheme.error
                                )
                            }
                        }
                        else -> {
                            Text(
                                text = "CONNECT",
                                style = MaterialTheme.typography.titleLarge,
                                fontWeight = FontWeight.ExtraBold,
                                letterSpacing = 1.5.sp,
                                color = MaterialTheme.colorScheme.onSurface,
                                textAlign = TextAlign.Center
                            )
                        }
                    }
                }
            }
        }

        Spacer(modifier = Modifier.height(10.dp))

        // State description badge beneath button
        val anyProxyRunning = proxyState.socks5Running || proxyState.httpRunning
        val proxyBindFailed = isConnected && isProxyMode && !anyProxyRunning && !proxyState.error.isNullOrBlank()
        val proxyPartialWarning = isConnected && isProxyMode && anyProxyRunning && !proxyState.error.isNullOrBlank()
        Text(
            text = when {
                isDisconnecting -> "Disconnecting..."
                isConnected -> if (isProxyMode) {
                    when {
                        proxyState.socks5Running && proxyState.httpRunning -> "Proxy listening"
                        anyProxyRunning -> proxyState.error ?: "Proxy partially running"
                        !proxyState.error.isNullOrBlank() -> "Proxy error: ${proxyState.error}"
                        else -> "Proxy starting..."
                    }
                } else {
                    "System-Wide VPN"
                }
                isPaused -> "Paused (Battery Saver)"
                isConnecting -> if (tunnelState is TunnelState.Reconnecting) "Reconnecting..." else "Connecting..."
                isError -> "Connection failed"
                !hasProfile -> "Import an .ovpn profile to connect"
                else -> "Ready to connect"
            },
            style = MaterialTheme.typography.bodyMedium,
            fontWeight = FontWeight.Medium,
            color = when {
                proxyBindFailed || isError -> MaterialTheme.colorScheme.error
                proxyPartialWarning -> MaterialTheme.colorScheme.tertiary
                isConnected -> connectedGreen
                isConnecting -> MaterialTheme.colorScheme.tertiary
                else -> MaterialTheme.colorScheme.onSurfaceVariant
            },
            textAlign = TextAlign.Center
        )
    }
}

