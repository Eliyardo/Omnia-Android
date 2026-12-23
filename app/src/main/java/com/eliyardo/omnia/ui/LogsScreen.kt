package com.eliyardo.omnia.ui

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.PersistableBundle
import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.DeleteSweep
import androidx.compose.material.icons.filled.Share
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.eliyardo.omnia.tunnel.TunnelLogBuffer
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun LogsScreen(
    viewModel: MainViewModel,
    onBack: () -> Unit,
    modifier: Modifier = Modifier
) {
    BackHandler(onBack = onBack)

    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val entries by TunnelLogBuffer.entries.collectAsState()
    val logLevel by viewModel.settings.logLevel.collectAsState(initial = TunnelLogBuffer.LEVEL_INFO)
    var filterMaxLevel by remember { mutableIntStateOf(TunnelLogBuffer.LEVEL_DEBUG) }

    val filtered = remember(entries, filterMaxLevel) {
        entries.filter { it.level <= filterMaxLevel }
    }

    val listState = rememberLazyListState()
    LaunchedEffect(filtered.lastOrNull()?.id) {
        if (filtered.isNotEmpty()) {
            listState.animateScrollToItem(filtered.lastIndex)
        }
    }

    Scaffold(
        modifier = modifier.fillMaxSize(),
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text(
                            text = "Connection Logs",
                            style = MaterialTheme.typography.titleLarge,
                            fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.onBackground
                        )
                        Text(
                            text = "${filtered.size} entries · Live session diagnostics",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(
                            Icons.AutoMirrored.Filled.ArrowBack,
                            contentDescription = "Back",
                            tint = MaterialTheme.colorScheme.onBackground
                        )
                    }
                },
                actions = {
                    IconButton(
                        onClick = {
                            val text = TunnelLogBuffer.exportText(filterMaxLevel)
                            if (text.isBlank()) {
                                Toast.makeText(context, "No logs to copy", Toast.LENGTH_SHORT).show()
                                return@IconButton
                            }
                            val cb = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                            val clip = ClipData.newPlainText("Omnia Logs", text)
                            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                                clip.description.extras = PersistableBundle().apply {
                                    putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
                                }
                            }
                            cb.setPrimaryClip(clip)
                            Toast.makeText(context, "Logs copied to clipboard", Toast.LENGTH_SHORT).show()
                        }
                    ) {
                        Icon(Icons.Default.ContentCopy, contentDescription = "Copy Logs")
                    }
                    IconButton(
                        onClick = {
                            val rawText = TunnelLogBuffer.exportText(filterMaxLevel)
                            if (rawText.isBlank()) {
                                Toast.makeText(context, "No logs to share", Toast.LENGTH_SHORT).show()
                                return@IconButton
                            }
                            val maxShareChars = 180_000 // Stay well under Android's 1 MB Binder limit
                            val text = if (rawText.length > maxShareChars) {
                                "...[truncated older entries]...\n" + rawText.takeLast(maxShareChars)
                            } else {
                                rawText
                            }
                            val shareIntent = Intent(Intent.ACTION_SEND).apply {
                                type = "text/plain"
                                putExtra(Intent.EXTRA_SUBJECT, "Omnia Connection Logs")
                                putExtra(Intent.EXTRA_TEXT, text)
                            }
                            try {
                                context.startActivity(Intent.createChooser(shareIntent, "Share Omnia Logs"))
                            } catch (_: Exception) {
                                Toast.makeText(context, "No app available to share logs", Toast.LENGTH_SHORT).show()
                            }
                        }
                    ) {
                        Icon(Icons.Default.Share, contentDescription = "Share Logs")
                    }
                    IconButton(onClick = { TunnelLogBuffer.clear() }) {
                        Icon(Icons.Default.DeleteSweep, contentDescription = "Clear Logs")
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.background
                )
            )
        },
        containerColor = MaterialTheme.colorScheme.background
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(horizontal = 16.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            // Filter + verbosity chips
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                listOf(
                    TunnelLogBuffer.LEVEL_DEBUG to "All",
                    TunnelLogBuffer.LEVEL_INFO to "Info",
                    TunnelLogBuffer.LEVEL_WARN to "Warn",
                    TunnelLogBuffer.LEVEL_ERROR to "Errors"
                ).forEach { (lvl, label) ->
                    FilterChip(
                        selected = filterMaxLevel == lvl,
                        onClick = { filterMaxLevel = lvl },
                        label = { Text(label, style = MaterialTheme.typography.labelSmall) }
                    )
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(
                    text = "Capture verbosity",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    listOf(
                        TunnelLogBuffer.LEVEL_WARN to "Warn",
                        TunnelLogBuffer.LEVEL_INFO to "Info",
                        TunnelLogBuffer.LEVEL_DEBUG to "Debug"
                    ).forEach { (lvl, label) ->
                        FilterChip(
                            selected = logLevel == lvl,
                            onClick = {
                                scope.launch { viewModel.settings.setLogLevel(lvl) }
                                TunnelLogBuffer.minLevel = lvl
                            },
                            label = { Text(label, style = MaterialTheme.typography.labelSmall) }
                        )
                    }
                }
            }

            Surface(
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f)
                    .border(1.dp, MaterialTheme.colorScheme.outlineVariant, RoundedCornerShape(12.dp)),
                shape = RoundedCornerShape(12.dp),
                color = MaterialTheme.colorScheme.surface
            ) {
                if (filtered.isEmpty()) {
                    Box(
                        modifier = Modifier.fillMaxSize(),
                        contentAlignment = Alignment.Center
                    ) {
                        Text(
                            text = "No log entries yet. Connect a profile to see live diagnostics.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                } else {
                    LazyColumn(
                        state = listState,
                        modifier = Modifier
                            .fillMaxSize()
                            .padding(10.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        items(filtered, key = { it.id }) { entry ->
                            val textColor = when {
                                entry.level <= TunnelLogBuffer.LEVEL_ERROR -> MaterialTheme.colorScheme.error
                                entry.level == TunnelLogBuffer.LEVEL_WARN -> MaterialTheme.colorScheme.tertiary
                                else -> MaterialTheme.colorScheme.onSurface
                            }
                            SelectionContainer {
                                Text(
                                    text = entry.formatLine(),
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 11.sp,
                                    lineHeight = 14.sp,
                                    color = textColor
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}
