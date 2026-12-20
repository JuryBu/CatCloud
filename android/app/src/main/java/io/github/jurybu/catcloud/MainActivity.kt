package io.github.jurybu.catcloud

import android.Manifest
import android.app.Activity
import android.content.ClipData
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLifecycleOwner
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import io.github.jurybu.catcloud.oem.RefreshRateHelper
import io.github.jurybu.catcloud.ui.AppViewModel
import io.github.jurybu.catcloud.ui.AppearanceTab
import io.github.jurybu.catcloud.ui.CatIcons
import io.github.jurybu.catcloud.ui.HomeTab
import io.github.jurybu.catcloud.ui.ImportSyncBottomSheet
import io.github.jurybu.catcloud.ui.NodesTab
import io.github.jurybu.catcloud.ui.QrScanScreen
import io.github.jurybu.catcloud.ui.SettingsTab
import io.github.jurybu.catcloud.ui.UpdateDialog
import io.github.jurybu.catcloud.ui.theme.CatCloudTheme
import io.github.jurybu.catcloud.ui.theme.FloatingGlassNavBar
import io.github.jurybu.catcloud.ui.theme.FloatingNavItem
import io.github.jurybu.catcloud.ui.theme.LocalCatPalette
import io.github.jurybu.catcloud.ui.theme.WallpaperBackdrop
import io.github.jurybu.catcloud.update.UpdateUiState
import java.io.File

class MainActivity : ComponentActivity() {

    private lateinit var viewModel: AppViewModel
    private var requestedPostNotifOnce = false
    private var pendingAfterNotifGrant: (() -> Unit)? = null

    private val postNotifPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { _ ->
        val next = pendingAfterNotifGrant
        pendingAfterNotifGrant = null
        next?.invoke()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        RefreshRateHelper.unlockHighRefreshRate(this)
        viewModel = AppViewModel(applicationContext)
        handleExternalIntent(intent)

        setContent {
            val uiState by viewModel.state.collectAsState()
            CatCloudTheme(settings = uiState.settings) {
                CatCloudRootScreen(
                    viewModel = viewModel,
                    onRequestConnect = { startConnectFlow ->
                        requestNotificationsThenConnect(startConnectFlow)
                    },
                )
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleExternalIntent(intent)
    }

    override fun onDestroy() {
        pendingAfterNotifGrant = null
        viewModel.close()
        super.onDestroy()
    }

    private fun requestNotificationsThenConnect(launchVpnPrepare: () -> Unit) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && !requestedPostNotifOnce) {
            val granted = ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.POST_NOTIFICATIONS,
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                requestedPostNotifOnce = true
                pendingAfterNotifGrant = launchVpnPrepare
                postNotifPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                return
            }
        }
        launchVpnPrepare()
    }

    private fun handleExternalIntent(intent: Intent?) {
        if (intent == null) return
        when (intent.action) {
            Intent.ACTION_SEND -> {
                val streamUri: Uri? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
                } else {
                    @Suppress("DEPRECATION")
                    intent.getParcelableExtra(Intent.EXTRA_STREAM)
                } ?: intent.clipData?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.uri
                if (streamUri != null) {
                    viewModel.importFromContentUri(streamUri)
                    return
                }
                val sharedText = intent.getStringExtra(Intent.EXTRA_TEXT)
                    ?: intent.clipData?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(this)?.toString()
                if (!sharedText.isNullOrBlank()) {
                    val installUrl = AppViewModel.extractInstallConfigSubscriptionUrl(sharedText)
                    if (!installUrl.isNullOrBlank()) {
                        viewModel.importSubscriptionUrl(installUrl, sourceLabel = "系统分享")
                    } else {
                        viewModel.handleScannedOrPastedText(sharedText, sourceLabel = "系统分享")
                    }
                }
            }
            Intent.ACTION_VIEW -> {
                val data = intent.data ?: return
                val rawStr = data.toString()
                when (data.scheme?.lowercase().orEmpty()) {
                    "clash", "catcloud" -> {
                        val subUrl = AppViewModel.extractInstallConfigSubscriptionUrl(rawStr)
                        if (!subUrl.isNullOrBlank()) {
                            viewModel.importSubscriptionUrl(subUrl, sourceLabel = "外部订阅")
                        } else {
                            viewModel.handleScannedOrPastedText(rawStr, sourceLabel = "外部唤起")
                        }
                    }
                    "catcloud-sync", "mmrelay" -> {
                        viewModel.handleScannedOrPastedText(rawStr, sourceLabel = "外部唤起")
                    }
                    "http", "https" -> {
                        viewModel.importSubscriptionUrl(rawStr, sourceLabel = "外部订阅")
                    }
                    "content", "file" -> {
                        viewModel.importFromContentUri(data)
                    }
                }
            }
        }
    }
}

@Composable
private fun CatCloudRootScreen(
    viewModel: AppViewModel,
    onRequestConnect: (launchVpnPrepare: () -> Unit) -> Unit,
) {
    val state by viewModel.state.collectAsState()
    val context = LocalContext.current
    val palette = LocalCatPalette.current
    val snackbarHostState = remember { SnackbarHostState() }

    var currentTab by remember { mutableIntStateOf(0) }
    var nodesInitialSubTab by remember { mutableStateOf<Int?>(null) }
    var showQrScanner by remember { mutableStateOf(false) }
    var showPinDialog by remember { mutableStateOf(false) }
    var showImportSheet by remember { mutableStateOf(false) }
    var pendingInstallApkPath by rememberSaveable { mutableStateOf<String?>(null) }
    val lifecycleOwner = LocalLifecycleOwner.current

    val vpnPermissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { res ->
        if (res.resultCode == Activity.RESULT_OK) {
            viewModel.connectVpn()
        } else {
            viewModel.showToast("未授予 VPN 权限，无法启动隧道")
        }
    }

    val filePickerLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri != null) {
            viewModel.importFromContentUri(uri)
        }
    }

    val wallpaperPickerLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.GetContent(),
    ) { uri ->
        if (uri != null) {
            viewModel.importCustomWallpaper(uri)
        }
    }

    val launchApkInstaller: (String) -> Unit = { apkPath ->
        runCatching {
            val installIntent = viewModel.buildInstallApkIntent(apkPath)
            context.startActivity(installIntent)
        }.onFailure { err ->
            viewModel.showToast("拉起系统安装器失败：${err.message ?: "请检查安装包权限"}")
        }
    }

    val unknownSourcesLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { _ ->
        val pendingPath = pendingInstallApkPath
        if (!pendingPath.isNullOrBlank() && viewModel.canInstallPackages()) {
            pendingInstallApkPath = null
            launchApkInstaller(pendingPath)
        }
    }

    // Fallback for OEM ROMs (e.g. RedMagic / EMUI) that open Unknown Sources in singleTask
    // and deliver an early onActivityResult before the user toggles the switch and returns.
    DisposableEffect(lifecycleOwner, pendingInstallApkPath) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                val pendingPath = pendingInstallApkPath
                if (!pendingPath.isNullOrBlank() && viewModel.canInstallPackages()) {
                    pendingInstallApkPath = null
                    launchApkInstaller(pendingPath)
                }
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    val triggerInstallApk: (String) -> Unit = { apkPath ->
        if (viewModel.canInstallPackages()) {
            launchApkInstaller(apkPath)
        } else {
            pendingInstallApkPath = apkPath
            runCatching {
                unknownSourcesLauncher.launch(viewModel.buildUnknownSourcesPermissionIntent())
            }.onFailure { err ->
                pendingInstallApkPath = null
                viewModel.showToast("无法打开应用安装授权页：${err.message}")
            }
        }
    }

    val triggerVpnToggle = {
        if (state.vpnStatus.running) {
            viewModel.disconnectVpn()
        } else if (state.nodes.none { it.enabled }) {
            viewModel.connectVpn()
        } else {
            onRequestConnect {
                val prep = VpnService.prepare(context)
                if (prep != null) {
                    vpnPermissionLauncher.launch(prep)
                } else {
                    viewModel.connectVpn()
                }
            }
        }
    }

    LaunchedEffect(state.toastMessage) {
        val msg = state.toastMessage ?: return@LaunchedEffect
        snackbarHostState.showSnackbar(msg)
        viewModel.clearToast()
    }

    if (showQrScanner) {
        QrScanScreen(
            onResult = { text ->
                showQrScanner = false
                viewModel.handleScannedOrPastedText(text, sourceLabel = "扫码")
            },
            onClose = {
                showQrScanner = false
                viewModel.preparePushFromRelayBox(null)
            },
        )
        return
    }

    val hasUpdateDot = state.updateState is UpdateUiState.Available ||
        state.updateState is UpdateUiState.ReadyToInstall
    val navItems = remember(hasUpdateDot) {
        listOf(
            FloatingNavItem(label = "首页", icon = CatIcons.Home),
            FloatingNavItem(label = "节点", icon = CatIcons.Nodes),
            FloatingNavItem(label = "外观", icon = CatIcons.Palette),
            FloatingNavItem(label = "设置", icon = CatIcons.Settings, badgeDot = hasUpdateDot),
        )
    }

    // Edge-to-edge full-screen ambient/custom wallpaper behind transparent Scaffold & floating pill bar
    Box(modifier = Modifier.fillMaxSize()) {
        WallpaperBackdrop(
            settings = state.settings,
            customBitmap = state.customWallpaperBitmap,
            modifier = Modifier.fillMaxSize(),
        )

        Scaffold(
            containerColor = Color.Transparent,
            snackbarHost = {
                SnackbarHost(
                    hostState = snackbarHostState,
                    modifier = Modifier.padding(bottom = 86.dp),
                )
            },
        ) { _ ->
            Box(modifier = Modifier.fillMaxSize()) {
                when (currentTab) {
                    0 -> HomeTab(
                        state = state,
                        onToggleConnect = triggerVpnToggle,
                        onOpenQrScan = {
                            viewModel.preparePushFromRelayBox(null)
                            showQrScanner = true
                        },
                        onOpenImportSheet = { showImportSheet = true },
                        onOpenAppearance = { currentTab = 2 },
                        onOpenUpdateDialog = viewModel::openUpdateDialog,
                        onSelectSingleNode = viewModel::selectSingleNode,
                        onSelectGroup = viewModel::selectMultiGroup,
                        onSelectNodeInsideGroup = viewModel::selectNodeInsideGroup,
                        onSetProxyMode = viewModel::setProxyMode,
                        onTogglePreAccel = viewModel::togglePreAccel,
                        onNavigateToRelays = {
                            nodesInitialSubTab = 1
                            currentTab = 1
                        },
                        onTestTargetedLatencies = viewModel::testNodesLatency,
                        onStopSpeedTest = viewModel::stopSpeedTest,
                    )
                    1 -> NodesTab(
                        state = state,
                        initialSubTab = nodesInitialSubTab,
                        onConsumeInitialSubTab = { nodesInitialSubTab = null },
                        onSelectSingleNode = viewModel::selectSingleNode,
                        onSelectGroup = viewModel::selectMultiGroup,
                        onSelectNodeInsideGroup = viewModel::selectNodeInsideGroup,
                        onDeleteGroup = viewModel::deleteMultiGroup,
                        onDeleteNode = viewModel::deleteNode,
                        onTestTargetedLatencies = viewModel::testNodesLatency,
                        onStartThroughputTest = viewModel::startSerialThroughputTest,
                        onStartPurityTest = viewModel::startSerialPurityTest,
                        onStopSpeedTest = viewModel::stopSpeedTest,
                        onSelectActiveRelay = viewModel::selectActiveRelay,
                        onSetPreAccelDispatchStrategy = viewModel::setPreAccelDispatchStrategy,
                        onTogglePreAccelAutoFailover = viewModel::togglePreAccelAutoFailover,
                        onDeleteRelay = viewModel::deleteRelay,
                        onProbeRelaysLatency = viewModel::probeAllRelaysLatency,
                        onOpenImportSheet = { showImportSheet = true },
                        onSetNodeChainDialer = viewModel::setNodeChainDialer,
                        onCloneNodeWithChain = viewModel::cloneNodeWithChain,
                    )
                    2 -> AppearanceTab(
                        settings = state.settings,
                        customWallpaperBitmap = state.customWallpaperBitmap,
                        onPreviewSettings = viewModel::previewAppearance,
                        onCommitSettings = viewModel::commitAppearance,
                        onPickCustomWallpaper = {
                            wallpaperPickerLauncher.launch("image/*")
                        },
                        onClearCustomWallpaper = viewModel::clearCustomWallpaper,
                        onResetDefaults = viewModel::resetAppearanceDefaults,
                    )
                    3 -> SettingsTab(
                        state = state,
                        onOpenQrScan = {
                            viewModel.preparePushFromRelayBox(null)
                            showQrScanner = true
                        },
                        onOpenPinDialog = { showPinDialog = true },
                        onImportClipboard = viewModel::importFromClipboardOnDemand,
                        onPickFile = { filePickerLauncher.launch(arrayOf("*/*")) },
                        onPushRelayBoxItem = { boxId ->
                            viewModel.preparePushFromRelayBox(boxId)
                            showQrScanner = true
                        },
                        onDeleteRelayBoxItem = viewModel::deleteRelayBoxItem,
                        onClearRelayBox = viewModel::clearRelayBox,
                        onLoadInstalledApps = viewModel::loadInstalledAppsIfNeeded,
                        onUpdatePerApp = viewModel::updatePerAppControl,
                        onSetBypassDomesticApps = viewModel::setBypassDomesticApps,
                        onOpenAppearanceTab = { currentTab = 2 },
                        onSetAutoStartOnBoot = viewModel::setAutoStartOnBoot,
                        onCheckForUpdateManual = viewModel::openUpdateDialog,
                        onToggleAutoCheckUpdate = viewModel::setAutoCheckUpdate,
                        onSetProtectCatLinkDirect = viewModel::setProtectCatLinkDirect,
                        onSetTunStack = viewModel::setTunStack,
                        onSetLogLevel = viewModel::setLogLevel,
                        onForceRestartCore = viewModel::forceRestartCore,
                        onRefreshLogs = viewModel::refreshLogs,
                        onCopyDiagnostics = viewModel::copyDiagnosticsToClipboard,
                        onExportAndShareDiagnostics = {
                            viewModel.exportDiagnosticReport { exportedFile ->
                                shareDiagnosticFile(context, exportedFile) { errMsg ->
                                    viewModel.showToast("已保存至 ${exportedFile.absolutePath}（分享面板启动失败：$errMsg）")
                                }
                            }
                        },
                        onSetPreAccelDispatchStrategy = viewModel::setPreAccelDispatchStrategy,
                        onSetPreAccelLbStrategy = viewModel::setPreAccelLbStrategy,
                        onTogglePreAccelSkip443Native = viewModel::togglePreAccelSkip443Native,
                        onToggleDomesticDirect = viewModel::toggleDomesticDirect,
                        onToggleBlockQuicUdp443 = viewModel::toggleBlockQuicUdp443,
                        onToggleCustomRulesOnly = viewModel::toggleCustomRulesOnly,
                        onClearAllNodes = viewModel::clearAllNodes,
                    )
                }

                FloatingGlassNavBar(
                    items = navItems,
                    selectedIndex = currentTab,
                    onSelect = { currentTab = it },
                    modifier = Modifier.align(Alignment.BottomCenter),
                )
            }
        }
    }

    if (state.showUpdateDialog && state.updateState !is UpdateUiState.Idle) {
        UpdateDialog(
            state = state.updateState,
            currentVersion = BuildConfig.VERSION_NAME,
            onDismiss = viewModel::dismissUpdateDialog,
            onStartDownload = viewModel::startUpdateDownload,
            onCancelDownload = viewModel::cancelUpdateDownload,
            onInstallApk = triggerInstallApk,
            onIgnoreVersion = viewModel::ignoreUpdateVersion,
            onRetryCheck = { viewModel.checkForUpdate(manual = true) },
        )
    }

    if (showImportSheet) {
        ImportSyncBottomSheet(
            onDismiss = { showImportSheet = false },
            onOpenQrScan = {
                viewModel.preparePushFromRelayBox(null)
                showQrScanner = true
            },
            onOpenPinDialog = { showPinDialog = true },
            onImportClipboard = viewModel::importFromClipboardOnDemand,
            onPickFile = { filePickerLauncher.launch(arrayOf("*/*")) },
        )
    }

    if (showPinDialog) {
        var hostText by remember { mutableStateOf("") }
        var portText by remember { mutableStateOf("") }
        var pinText by remember { mutableStateOf("") }
        var pinInputError by remember { mutableStateOf<String?>(null) }
        AlertDialog(
            onDismissRequest = { showPinDialog = false },
            title = { Text("输入 6 位配对码拉取") },
            text = {
                Column {
                    OutlinedTextField(
                        value = hostText,
                        onValueChange = {
                            hostText = it
                            pinInputError = null
                        },
                        label = { Text("电脑局域网 IP 或自定义地址") },
                        placeholder = { Text("例如 192.168.1.10") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Spacer(Modifier.height(8.dp))
                    OutlinedTextField(
                        value = portText,
                        onValueChange = {
                            portText = it.filter { ch -> ch.isDigit() }
                            pinInputError = null
                        },
                        label = { Text("端口") },
                        placeholder = { Text(stringResource(R.string.pin_port_placeholder)) },
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Spacer(Modifier.height(8.dp))
                    OutlinedTextField(
                        value = pinText,
                        onValueChange = {
                            pinText = it
                            pinInputError = null
                        },
                        label = { Text("6 位一次性配对码") },
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    if (!pinInputError.isNullOrBlank()) {
                        Spacer(Modifier.height(6.dp))
                        Text(
                            text = pinInputError!!,
                            color = palette.danger,
                            fontSize = 12.sp,
                        )
                    }
                }
            },
            confirmButton = {
                Button(onClick = {
                    val host = hostText.trim()
                    val isExplicitUrl = host.startsWith("http://", ignoreCase = true) ||
                        host.startsWith("https://", ignoreCase = true)
                    val parsedPort = portText.trim().toIntOrNull()
                    val effectivePort = when {
                        parsedPort != null -> parsedPort
                        isExplicitUrl && portText.isBlank() -> if (host.startsWith("https://", ignoreCase = true)) 443 else 80
                        else -> null
                    }
                    val pin = pinText.trim()
                    when {
                        host.isEmpty() -> pinInputError = "请输入电脑端局域网 IP 或地址"
                        effectivePort == null || effectivePort !in 1..65535 -> pinInputError = "请输入电脑端显示的端口号 (1-65535)"
                        pin.isEmpty() -> pinInputError = "请输入 6 位一次性配对码"
                        else -> {
                            showPinDialog = false
                            viewModel.pullWithSixDigitPin(host, effectivePort, pin)
                        }
                    }
                }) { Text("拉取并预览") }
            },
            dismissButton = {
                TextButton(onClick = { showPinDialog = false }) { Text("取消") }
            },
        )
    }

    state.pendingImportBundle?.let { bundle ->
        val incomingGroups = bundle.preview.groupsDoc?.groups.orEmpty()
        val hasGroupsInBundle = incomingGroups.isNotEmpty()
        var saveToBox by remember(bundle.pendingId) { mutableStateOf(true) }
        var overwriteExistingConfig by remember(bundle.pendingId) { mutableStateOf(hasGroupsInBundle) }
        AlertDialog(
            onDismissRequest = {
                if (!state.busy) viewModel.dismissPendingImport()
            },
            title = { Text(if (hasGroupsInBundle) "确认同步设备配置" else "确认导入配置包") },
            text = {
                Column {
                    Text(
                        "包含 ${bundle.preview.nodes.size} 个节点、${bundle.preview.relays.size} 条国内中转、${incomingGroups.size} 个多选组",
                        fontSize = 13.sp,
                    )
                    if (hasGroupsInBundle) {
                        Spacer(Modifier.height(4.dp))
                        val groupPreviewText = incomingGroups.take(6).joinToString(" · ") { g ->
                            val count = maxOf(g.memberSyncKeys.size, g.memberFingerprints.size)
                            if (count > 0) "${g.name}($count)" else g.name
                        } + if (incomingGroups.size > 6) " 等 ${incomingGroups.size} 组" else ""
                        Text(
                            "将独立保留多选组：$groupPreviewText（不会合并成一个包）",
                            fontSize = 12.sp,
                            color = palette.accentStarBlue,
                        )
                    }
                    val chainEntryCount = bundle.preview.nodeMetaBundle?.entries?.count { it.chainDialer != null } ?: 0
                    val cloneEntryCount = bundle.preview.nodeMetaBundle?.entries?.count { it.isLocalClone } ?: 0
                    if (chainEntryCount > 0 || cloneEntryCount > 0) {
                        Text(
                            "含 $chainEntryCount 条落地链式绑定（其中 $cloneEntryCount 个独立链式副本）",
                            fontSize = 12.sp,
                            color = palette.accentStarBlue,
                        )
                    }
                    if (bundle.preview.syncPrefsBundle != null) {
                        Text(
                            "含便携网络偏好（自动同步提速策略与直连规则，保留手机主题、壁纸与分应用）",
                            fontSize = 12.sp,
                            color = palette.textSecondary,
                        )
                    }
                    Spacer(Modifier.height(2.dp))
                    Text("来源：${bundle.sourceLabel} · 包名：${bundle.preview.manifest.name}", fontSize = 11.sp, color = palette.textSecondary)
                    Spacer(Modifier.height(8.dp))
                    if (hasGroupsInBundle) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Checkbox(
                                checked = overwriteExistingConfig,
                                onCheckedChange = { overwriteExistingConfig = it },
                                enabled = !state.busy,
                            )
                            Text(
                                "以来源端为准完整对齐分组与路线（推荐，保留手机外观、壁纸与分应用）",
                                fontSize = 12.sp,
                            )
                        }
                        if (!overwriteExistingConfig) {
                            Text(
                                "取消勾选将仅做增量追加，不改动手机现有多选组和当前路线",
                                fontSize = 11.sp,
                                color = palette.textSecondary,
                            )
                        }
                    }
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(
                            checked = saveToBox,
                            onCheckedChange = { saveToBox = it },
                            enabled = !state.busy,
                        )
                        Text("同时暂存到随身接力箱（端到端加密 7 天有效，方便再推给其他设备）", fontSize = 12.sp)
                    }
                }
            },
            confirmButton = {
                Button(
                    enabled = !state.busy,
                    onClick = { viewModel.confirmImportPendingBundle(saveToBox, overwriteExistingConfig) },
                ) {
                    Text(
                        when {
                            state.busy -> "同步导入中…"
                            overwriteExistingConfig -> "完整对齐同步"
                            else -> "增量合并导入"
                        },
                    )
                }
            },
            dismissButton = {
                TextButton(
                    enabled = !state.busy,
                    onClick = viewModel::dismissPendingImport,
                ) { Text("取消") }
            },
        )
    }

    if (state.pendingCcsyncId != null) {
        var password by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = viewModel::dismissPendingCcsync,
            title = { Text("解密离线 .ccsync 配置包") },
            text = {
                Column {
                    Text("可扫描桌面生成的密钥二维码，或输入加密口令解锁。", fontSize = 13.sp)
                    Spacer(Modifier.height(8.dp))
                    OutlinedTextField(
                        value = password,
                        onValueChange = { password = it },
                        label = { Text("口令（可选）") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            },
            confirmButton = {
                Button(onClick = {
                    if (password.isNotEmpty()) {
                        viewModel.decryptPendingCcsyncWithPassword(password)
                    } else {
                        showQrScanner = true
                    }
                }) { Text(if (password.isNotEmpty()) "口令解密" else "扫密钥二维码") }
            },
            dismissButton = {
                TextButton(onClick = viewModel::dismissPendingCcsync) { Text("取消") }
            },
        )
    }
}

private fun shareDiagnosticFile(
    context: Context,
    file: File,
    onError: (String) -> Unit,
) {
    runCatching {
        val uri = FileProvider.getUriForFile(
            context,
            "${BuildConfig.APPLICATION_ID}.fileprovider",
            file,
        )
        val shareIntent = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_STREAM, uri)
            putExtra(Intent.EXTRA_SUBJECT, context.getString(R.string.diag_share_subject))
            clipData = ClipData.newUri(context.contentResolver, file.name, uri)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        val chooser = Intent.createChooser(
            shareIntent,
            context.getString(R.string.diag_share_chooser_title),
        ).apply {
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        if (context !is Activity) {
            chooser.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        context.startActivity(chooser)
    }.onFailure { err ->
        onError(err.message ?: "未找到可分享应用")
    }
}
