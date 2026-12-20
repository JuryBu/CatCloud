package io.github.jurybu.catcloud.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import androidx.compose.runtime.Immutable
import androidx.compose.ui.graphics.ImageBitmap
import io.github.jurybu.catcloud.BuildConfig
import io.github.jurybu.catcloud.data.AppDatabase
import io.github.jurybu.catcloud.data.AppSettings
import io.github.jurybu.catcloud.data.CHAIN_DIALER_CLEARED_SENTINEL
import io.github.jurybu.catcloud.data.DiagnosticExportHelper
import io.github.jurybu.catcloud.data.InstalledAppInfo
import io.github.jurybu.catcloud.data.LOCAL_CHAIN_CLONES_SUB_ID
import io.github.jurybu.catcloud.data.LogRingStore
import io.github.jurybu.catcloud.data.MultiGroupRecord
import io.github.jurybu.catcloud.data.NodeFingerprint
import io.github.jurybu.catcloud.data.PerAppMode
import io.github.jurybu.catcloud.data.PreAccelDispatchStrategy
import io.github.jurybu.catcloud.data.PreAccelLbStrategy
import io.github.jurybu.catcloud.data.PreAccelRelayRecord
import io.github.jurybu.catcloud.data.ProxyMode
import io.github.jurybu.catcloud.data.ProxyNodeRecord
import io.github.jurybu.catcloud.data.RelayBoxItem
import io.github.jurybu.catcloud.data.RouteMode
import io.github.jurybu.catcloud.data.ShareBundleCodec
import io.github.jurybu.catcloud.data.ShareBundlePreview
import io.github.jurybu.catcloud.data.SpeedTestProgress
import io.github.jurybu.catcloud.data.ThemePreference
import io.github.jurybu.catcloud.data.VpnRuntimeStatus
import io.github.jurybu.catcloud.engine.ConfigCompiler
import io.github.jurybu.catcloud.engine.SpeedTester
import io.github.jurybu.catcloud.sync.LanSyncClient
import io.github.jurybu.catcloud.sync.ParsedSyncUri
import io.github.jurybu.catcloud.sync.SyncCrypto
import io.github.jurybu.catcloud.sync.SyncDiagnostics
import io.github.jurybu.catcloud.sync.SyncRole
import io.github.jurybu.catcloud.ui.theme.WallpaperStorage
import io.github.jurybu.catcloud.update.AndroidUpdateManifest
import io.github.jurybu.catcloud.update.AppUpdateManager
import io.github.jurybu.catcloud.update.UpdateUiState
import io.github.jurybu.catcloud.vpn.ActiveConnectionInfo
import io.github.jurybu.catcloud.vpn.VpnServiceController
import io.github.jurybu.catcloud.vpn.selectChainRelaySwitchConnectionIds
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import okhttp3.Credentials
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URLDecoder
import java.net.URLEncoder
import java.security.SecureRandom
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import org.json.JSONObject

@Immutable
data class PendingImportBundle(
    val pendingId: String,
    val zipFpHex16: String,
    val preview: ShareBundlePreview,
    val sourceLabel: String,
)

@Immutable
data class CatCloudUiState(
    val nodes: List<ProxyNodeRecord> = emptyList(),
    val relays: List<PreAccelRelayRecord> = emptyList(),
    val groups: List<MultiGroupRecord> = emptyList(),
    val settings: AppSettings = AppSettings(),
    val relayBoxItems: List<RelayBoxItem> = emptyList(),
    val vpnStatus: VpnRuntimeStatus = VpnRuntimeStatus(),
    val speedTestProgress: SpeedTestProgress = SpeedTestProgress(),
    val installedApps: List<InstalledAppInfo> = emptyList(),
    val loadingInstalledApps: Boolean = false,
    val recentLogs: List<String> = emptyList(),
    val busy: Boolean = false,
    val toastMessage: String? = null,
    val pendingImportBundle: PendingImportBundle? = null,
    val pendingCcsyncId: String? = null,
    val pendingPushRelayBoxId: String? = null,
    val customWallpaperBitmap: ImageBitmap? = null,
    val updateState: UpdateUiState = UpdateUiState.Idle,
    val showUpdateDialog: Boolean = false,
)

class AppViewModel(private val appContext: Context) {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val db = AppDatabase(appContext)
    private val logDir = File(appContext.filesDir, "logs")
    private val logStore = LogRingStore(logDir, filePrefix = "catcloud-ui")
    private val vpnController = VpnServiceController(appContext)
    private val syncClient = LanSyncClient()
    private val speedTester = SpeedTester()
    private val controllerHttpClient = OkHttpClient.Builder()
        .connectTimeout(2500, TimeUnit.MILLISECONDS)
        .readTimeout(3500, TimeUnit.MILLISECONDS)
        .build()
    private val updateManager = AppUpdateManager(appContext)
    private val vpnConfigMutex = Mutex()
    private val appearanceWriteMutex = Mutex()
    private val configGeneration = AtomicLong(0L)
    private val speedTestRunSeq = AtomicLong(0L)

    private val pendingZipBytesById = ConcurrentHashMap<String, ByteArray>()
    private val pendingCcsyncBytesById = ConcurrentHashMap<String, ByteArray>()

    @Volatile
    private var activeMixedPort: Int = 0

    @Volatile
    private var activeMixedSecret: String = ""

    private val _state = MutableStateFlow(CatCloudUiState())
    val state: StateFlow<CatCloudUiState> = _state.asStateFlow()

    private var statusPollJob: Job? = null
    private var speedTestJob: Job? = null
    private var updateCheckJob: Job? = null
    private var updateDownloadJob: Job? = null

    init {
        loadInitialData()
        startLightStatusPoller()
    }

    private fun loadInitialData() {
        scope.launch {
            val (nodes, relays, groups, settings, boxItems) = withContext(Dispatchers.IO) {
                Tuple5(
                    db.listNodes(),
                    db.listRelays(),
                    db.listGroups(),
                    db.loadSettings(),
                    db.listRelayBoxItems(),
                )
            }
            val customBitmap = if (settings.customWallpaperFile.isNotBlank()) {
                WallpaperStorage.loadCustomWallpaperBitmap(appContext, settings.customWallpaperFile)
            } else {
                null
            }
            val vpnStatus = vpnController.pollStatusIfRunning()
            syncCachedMixedFromStatus(vpnStatus)
            _state.update {
                it.copy(
                    nodes = nodes,
                    relays = relays,
                    groups = groups,
                    settings = settings,
                    relayBoxItems = boxItems,
                    vpnStatus = vpnStatus,
                    customWallpaperBitmap = customBitmap,
                )
            }
            withContext(Dispatchers.IO) {
                updateManager.cleanupStaleDownloads(BuildConfig.VERSION_CODE)
            }
            if (settings.autoCheckUpdate) {
                scheduleSilentAutoUpdateCheck()
            }
        }
    }

    private fun scheduleSilentAutoUpdateCheck() {
        updateCheckJob?.cancel()
        updateCheckJob = scope.launch {
            delay(3200L)
            if (_state.value.settings.autoCheckUpdate) {
                checkForUpdateInternal(manual = false)
            }
        }
    }

    private fun startLightStatusPoller() {
        statusPollJob?.cancel()
        statusPollJob = scope.launch {
            while (isActive) {
                delay(2500L)
                // Zero-wake guard: pollStatusIfRunning checks system VPN transport first
                val status = vpnController.pollStatusIfRunning()
                syncCachedMixedFromStatus(status)
                _state.update { cur ->
                    if (cur.vpnStatus == status) cur else cur.copy(vpnStatus = status)
                }
            }
        }
    }

    private fun syncCachedMixedFromStatus(status: VpnRuntimeStatus) {
        if (status.running && status.mixedPort > 0 && status.mixedSecret.isNotBlank()) {
            activeMixedPort = status.mixedPort
            activeMixedSecret = status.mixedSecret
        }
    }

    private fun generateRandomHexSecret(bytesLen: Int = 32): String {
        val buf = ByteArray(bytesLen)
        SecureRandom().nextBytes(buf)
        return NodeFingerprint.toHexLower(buf)
    }

    private fun resolveLocalMixedCredentials(
        status: VpnRuntimeStatus,
        forceNew: Boolean = false,
    ): Pair<Int, String> {
        if (!forceNew) {
            if (status.mixedPort > 0 && status.mixedSecret.isNotBlank()) {
                activeMixedPort = status.mixedPort
                activeMixedSecret = status.mixedSecret
                return status.mixedPort to status.mixedSecret
            }
            if (activeMixedPort > 0 && activeMixedSecret.isNotBlank()) {
                return activeMixedPort to activeMixedSecret
            }
        }
        val port = ConfigCompiler.allocateLoopbackPort()
        val secret = generateRandomHexSecret(32)
        activeMixedPort = port
        activeMixedSecret = secret
        return port to secret
    }

    private val syncOperationInFlight = java.util.concurrent.atomic.AtomicBoolean(false)

    private fun storePendingImportBundle(
        zipBytes: ByteArray,
        zipFpHex16: String,
        preview: ShareBundlePreview,
        sourceLabel: String,
    ): PendingImportBundle {
        pendingZipBytesById.clear()
        val id = UUID.randomUUID().toString()
        pendingZipBytesById[id] = zipBytes
        return PendingImportBundle(
            pendingId = id,
            zipFpHex16 = zipFpHex16,
            preview = preview,
            sourceLabel = sourceLabel,
        )
    }

    private fun storePendingCcsyncBytes(bytes: ByteArray): String {
        pendingCcsyncBytesById.clear()
        val id = UUID.randomUUID().toString()
        pendingCcsyncBytesById[id] = bytes
        return id
    }

    fun clearToast() {
        _state.update { it.copy(toastMessage = null) }
    }

    fun showToast(msg: String) {
        _state.update { it.copy(toastMessage = msg) }
    }

    fun dismissPendingImport() {
        pendingZipBytesById.clear()
        _state.update { it.copy(pendingImportBundle = null) }
    }

    fun dismissPendingCcsync() {
        pendingCcsyncBytesById.clear()
        _state.update { it.copy(pendingCcsyncId = null) }
    }

    fun preparePushFromRelayBox(itemId: String?) {
        _state.update { it.copy(pendingPushRelayBoxId = itemId) }
    }

    // ---- VPN Lifecycle & Routing Selection ----

    private fun cancelActiveSpeedTestInternal() {
        speedTestRunSeq.incrementAndGet()
        speedTester.cancelActive()
        speedTestJob?.cancel()
        speedTestJob = null
        if (_state.value.speedTestProgress.running) {
            _state.update { it.copy(speedTestProgress = SpeedTestProgress(running = false)) }
        }
    }

    fun connectVpn() {
        cancelActiveSpeedTestInternal()
        scope.launch {
            vpnConfigMutex.withLock {
                configGeneration.incrementAndGet()
                val cur = _state.value
                if (cur.nodes.none { it.enabled }) {
                    showToast("请先扫码同步或导入至少 1 个代理节点")
                    return@withLock
                }
                _state.update { it.copy(busy = true) }
                val result = withContext(Dispatchers.IO) {
                    runCatching {
                        val effectiveSettings = ensureValidActiveRoute(cur.settings, cur.nodes, cur.groups)
                        if (effectiveSettings != cur.settings) db.saveSettings(effectiveSettings)
                        val (mixedPort, mixedSecret) = resolveLocalMixedCredentials(cur.vpnStatus, forceNew = true)
                        val compiled = ConfigCompiler.compile(
                            settings = effectiveSettings,
                            nodes = cur.nodes,
                            groups = cur.groups,
                            relays = cur.relays,
                            localMixedPort = mixedPort,
                            localMixedSecret = mixedSecret,
                        )
                        activeMixedPort = compiled.localMixedPort
                        activeMixedSecret = compiled.localMixedSecret
                        val cfgFile = db.writeRuntimeConfigAtomically(compiled.yaml)
                        db.clearTempProbeConfig()
                        val updatedSettings = effectiveSettings.copy(lastVpnWasRunning = true)
                        db.saveSettings(updatedSettings)
                        db.writeBootSnapshotAtomically(
                            configPath = cfgFile.absolutePath,
                            settings = updatedSettings,
                            activeNodeName = compiled.activeGroupOrNodeName,
                            activeNodeCount = compiled.activeNodeCount,
                            wasRunning = true,
                            controllerGroupName = compiled.controllerGroupName,
                            tunMtu = compiled.effectiveTunMtu,
                            routeMode = updatedSettings.routeMode.wireValue,
                        )
                        val startRes = vpnController.startVpn(
                            configPath = cfgFile.absolutePath,
                            perAppMode = updatedSettings.perAppMode.wireValue,
                            perAppPackages = updatedSettings.perAppPackages,
                            activeNodeName = compiled.activeGroupOrNodeName,
                            activeNodeCount = compiled.activeNodeCount,
                            controllerGroupName = compiled.controllerGroupName,
                            tunMtu = compiled.effectiveTunMtu,
                            routeMode = updatedSettings.routeMode.wireValue,
                        )
                        Pair(updatedSettings, startRes)
                    }
                }
                val status = vpnController.pollStatusIfRunning()
                syncCachedMixedFromStatus(status)
                result.fold(
                    onSuccess = { (newSettings, startRes) ->
                        val ok = startRes == "OK"
                        logStore.append("UI", "startVpn -> $startRes")
                        _state.update {
                            it.copy(
                                busy = false,
                                settings = newSettings,
                                vpnStatus = status,
                                toastMessage = if (ok) "已连接猫猫云梯" else "连接失败：$startRes",
                            )
                        }
                    },
                    onFailure = { err ->
                        logStore.append("UI", "connectVpn failed: ${err.message}")
                        _state.update {
                            it.copy(busy = false, vpnStatus = status, toastMessage = "启动失败：${err.message}")
                        }
                    },
                )
            }
        }
    }

    fun disconnectVpn() {
        cancelActiveSpeedTestInternal()
        scope.launch {
            vpnConfigMutex.withLock {
                configGeneration.incrementAndGet()
                _state.update { it.copy(busy = true) }
                activeMixedPort = 0
                activeMixedSecret = ""
                withContext(Dispatchers.IO) {
                    val cur = _state.value
                    val updated = cur.settings.copy(lastVpnWasRunning = false)
                    db.saveSettings(updated)
                    db.clearTempProbeConfig()
                    val cfgPath = File(appContext.filesDir, AppDatabase.RUNTIME_CONFIG_FILENAME).absolutePath
                    db.writeBootSnapshotAtomically(
                        configPath = cfgPath,
                        settings = updated,
                        activeNodeName = cur.vpnStatus.activeNodeName,
                        activeNodeCount = cur.vpnStatus.activeNodeCount,
                        wasRunning = false,
                        controllerGroupName = cur.vpnStatus.controllerGroupName.ifBlank { cur.vpnStatus.activeNodeName },
                        tunMtu = cur.vpnStatus.tunMtu,
                        routeMode = updated.routeMode.wireValue,
                    )
                }
                vpnController.stopVpn()
                logStore.append("UI", "VPN disconnected by user")
                _state.update {
                    it.copy(
                        busy = false,
                        settings = it.settings.copy(lastVpnWasRunning = false),
                        vpnStatus = VpnRuntimeStatus(running = false, state = "stopped"),
                        toastMessage = "已断开连接",
                    )
                }
            }
        }
    }

    fun forceRestartCore() {
        cancelActiveSpeedTestInternal()
        scope.launch {
            vpnConfigMutex.withLock {
                configGeneration.incrementAndGet()
                _state.update { it.copy(busy = true) }
                val res = vpnController.forceRestartCore()
                val status = vpnController.pollStatusIfRunning()
                syncCachedMixedFromStatus(status)
                logStore.append("UI", "forceRestartCore -> $res")
                _state.update {
                    it.copy(
                        busy = false,
                        vpnStatus = status,
                        toastMessage = if (res == "OK") "核心已强制重启并恢复连接" else "重启结果：$res",
                    )
                }
            }
        }
    }

    fun selectSingleNode(nodeId: String) {
        updateSettingsAndMaybeReload {
            it.copy(routeMode = RouteMode.SINGLE, activeSingleNodeId = nodeId)
        }
    }

    fun selectMultiGroup(groupId: String) {
        val cur = _state.value
        val chainOnlyIds = ShareBundleCodec.identifyChainOnlyGroupIds(
            groups = cur.groups,
            nodes = cur.nodes,
            activeGroupId = if (cur.settings.routeMode == RouteMode.GROUP) cur.settings.activeGroupId else null,
        )
        if (chainOnlyIds.contains(groupId)) {
            showToast("该组为链式前置池，仅供落地节点接力，请展开组内切换前置节点")
            return
        }
        updateSettingsAndMaybeReload {
            it.copy(routeMode = RouteMode.GROUP, activeGroupId = groupId)
        }
    }

    /**
     * Switch the active member node inside a smart multi-select group while preserving RouteMode.GROUP
     * (or for a chain-only front pool, switch its active relay member without hijacking the primary route).
     * Uses zero-disruption REST PUT `/proxies/<group>` when already running on that group, drains stale
     * chain-front connections on front-pool switches, and persists `active_node_id` + `runtime_config.yaml`
     * for cold-boot consistency.
     */
    fun selectNodeInsideGroup(groupId: String, nodeId: String) {
        cancelActiveSpeedTestInternal()
        scope.launch {
            vpnConfigMutex.withLock {
                configGeneration.incrementAndGet()
                val cur = _state.value
                val group = cur.groups.firstOrNull { it.id == groupId } ?: return@withLock
                val node = cur.nodes.firstOrNull { it.id == nodeId && it.enabled } ?: return@withLock

                val chainOnlyIds = ShareBundleCodec.identifyChainOnlyGroupIds(
                    groups = cur.groups,
                    nodes = cur.nodes,
                    activeGroupId = if (cur.settings.routeMode == RouteMode.GROUP) cur.settings.activeGroupId else null,
                )
                val isChainFrontPool = chainOnlyIds.contains(groupId)
                val isLbGroup = group.mode.trim().lowercase().startsWith("load_balance")
                if (isChainFrontPool && isLbGroup) {
                    showToast("前置池「${group.name}」为均衡模式，由均衡策略自动分发，无需手动固定单节点")
                    return@withLock
                }

                val prevActiveNodeId = group.activeNodeId
                val updatedGroups = cur.groups.map { g ->
                    if (g.id == groupId) g.copy(activeNodeId = nodeId) else g
                }
                val alreadyOnThisGroup = isChainFrontPool || (
                    cur.settings.routeMode == RouteMode.GROUP &&
                        cur.settings.activeGroupId == groupId
                    )
                val nextSettings = if (isChainFrontPool) {
                    cur.settings
                } else {
                    cur.settings.copy(
                        routeMode = RouteMode.GROUP,
                        activeGroupId = groupId,
                    )
                }

                _state.update {
                    it.copy(
                        groups = updatedGroups,
                        settings = nextSettings,
                    )
                }

                val liveStatus = vpnController.pollStatusIfRunning()
                syncCachedMixedFromStatus(liveStatus)

                val outcome = withContext(Dispatchers.IO) {
                    db.updateGroupActiveNode(groupId, nodeId)
                    if (!isChainFrontPool) {
                        db.saveSettings(nextSettings)
                    }
                    if (cur.nodes.none { it.enabled }) return@withContext "OK_NO_NODES"

                    runCatching {
                        val (mixedPort, mixedSecret) = resolveLocalMixedCredentials(liveStatus, forceNew = false)
                        val compiled = ConfigCompiler.compile(
                            settings = nextSettings,
                            nodes = cur.nodes,
                            groups = updatedGroups,
                            relays = cur.relays,
                            localMixedPort = mixedPort,
                            localMixedSecret = mixedSecret,
                        )
                        activeMixedPort = compiled.localMixedPort
                        activeMixedSecret = compiled.localMixedSecret
                        val cfgFile = db.writeRuntimeConfigAtomically(compiled.yaml)
                        db.writeBootSnapshotAtomically(
                            configPath = cfgFile.absolutePath,
                            settings = nextSettings,
                            activeNodeName = compiled.activeGroupOrNodeName,
                            activeNodeCount = compiled.activeNodeCount,
                            wasRunning = liveStatus.running,
                            controllerGroupName = compiled.controllerGroupName,
                            tunMtu = compiled.effectiveTunMtu,
                            routeMode = nextSettings.routeMode.wireValue,
                        )
                        if (!liveStatus.running) {
                            return@runCatching "OK_OFFLINE"
                        }
                        val compiledProxyName = compiled.compiledNodeNameById[nodeId] ?: node.name
                        val targetGroupName = compiled.compiledGroupNameById[groupId]
                            ?.trim()
                            ?.takeIf { it.isNotEmpty() }
                            ?: if (isChainFrontPool) {
                                group.name.trim().ifEmpty { group.id }
                            } else {
                                compiled.controllerGroupName
                            }
                        if (alreadyOnThisGroup && !isLbGroup && liveStatus.restPort in 1..65535 && liveStatus.restSecret.isNotBlank()) {
                            val liveOldFront = if (isChainFrontPool) {
                                speedTester.queryGroupCurrentSelection(
                                    restPort = liveStatus.restPort,
                                    restSecret = liveStatus.restSecret,
                                    groupName = targetGroupName,
                                )?.trim()?.takeIf { it.isNotEmpty() }
                                    ?: prevActiveNodeId?.let { compiled.compiledNodeNameById[it] }
                            } else {
                                null
                            }
                            val shouldDrainOldFront = isChainFrontPool &&
                                !liveOldFront.isNullOrBlank() &&
                                liveOldFront != compiledProxyName
                            val connsBeforeSwitch = if (shouldDrainOldFront) {
                                fetchControllerConnections(liveStatus.restPort, liveStatus.restSecret)
                            } else {
                                emptyList()
                            }

                            val switched = speedTester.selectProxyInGroup(
                                restPort = liveStatus.restPort,
                                restSecret = liveStatus.restSecret,
                                groupName = targetGroupName,
                                proxyName = compiledProxyName,
                            )
                            if (switched) {
                                if (shouldDrainOldFront && liveOldFront != null) {
                                    val verifiedNow = speedTester.queryGroupCurrentSelection(
                                        restPort = liveStatus.restPort,
                                        restSecret = liveStatus.restSecret,
                                        groupName = targetGroupName,
                                    )?.trim()
                                    if (verifiedNow == compiledProxyName) {
                                        val staleIds = selectChainRelaySwitchConnectionIds(
                                            connectionsBeforeSwitch = connsBeforeSwitch,
                                            oldFrontNodeName = liveOldFront,
                                            newFrontNodeName = compiledProxyName,
                                            chainGroupName = targetGroupName,
                                        )
                                        var closed = 0
                                        for (connId in staleIds) {
                                            if (closeControllerConnection(liveStatus.restPort, liveStatus.restSecret, connId)) {
                                                closed++
                                            }
                                        }
                                        logStore.append(
                                            "UI",
                                            "Chain front switch [$targetGroupName]: $liveOldFront -> $compiledProxyName (drained $closed stale connection(s))",
                                        )
                                    }
                                }
                                return@runCatching "OK_INSTANT"
                            }
                        }
                        vpnController.reloadVpn(
                            configPath = cfgFile.absolutePath,
                            activeNodeName = compiled.activeGroupOrNodeName,
                            activeNodeCount = compiled.activeNodeCount,
                            controllerGroupName = compiled.controllerGroupName,
                            tunMtu = compiled.effectiveTunMtu,
                            routeMode = nextSettings.routeMode.wireValue,
                        )
                    }.getOrElse { "ERR:${it.message}" }
                }

                val prefixLabel = if (isChainFrontPool) "已切前置池「${group.name}」→ ${node.name}" else "已切至「${group.name}」· ${node.name}"
                when (outcome) {
                    "OK_INSTANT", "OK" -> {
                        val st = vpnController.pollStatusIfRunning()
                        syncCachedMixedFromStatus(st)
                        _state.update {
                            it.copy(
                                vpnStatus = st,
                                toastMessage = prefixLabel,
                            )
                        }
                    }
                    "OK_OFFLINE" -> {
                        showToast(if (isChainFrontPool) "已设前置池「${group.name}」→ ${node.name}" else "已选中「${group.name}」· ${node.name}")
                    }
                    "OK_NOT_RUNNING", "OK_NO_NODES" -> Unit
                    else -> showToast("组内切换提示：$outcome")
                }
            }
        }
    }

    fun setProxyMode(mode: ProxyMode) {
        updateSettingsAndMaybeReload { it.copy(proxyMode = mode) }
    }

    fun togglePreAccel(enabled: Boolean) {
        if (enabled && _state.value.relays.none { it.enabled }) {
            showToast("请先在「节点 → 国内提速」添加或同步中转线路")
            return
        }
        updateSettingsAndMaybeReload { it.copy(preaccelEnabled = enabled) }
    }

    fun togglePreAccelAutoFailover(autoFailover: Boolean) {
        updateSettingsAndMaybeReload { it.copy(preaccelAutoFailover = autoFailover) }
    }

    fun selectActiveRelay(relayId: String) {
        updateSettingsAndMaybeReload {
            it.copy(
                preaccelDispatchStrategy = PreAccelDispatchStrategy.FALLBACK,
                preaccelActiveRelayId = relayId,
            )
        }
    }

    fun setPreAccelDispatchStrategy(strategy: PreAccelDispatchStrategy) {
        updateSettingsAndMaybeReload {
            val nextRelayId = if (strategy == PreAccelDispatchStrategy.AUTO || strategy == PreAccelDispatchStrategy.LOAD_BALANCE) {
                null
            } else {
                it.preaccelActiveRelayId
            }
            it.copy(
                preaccelDispatchStrategy = strategy,
                preaccelActiveRelayId = nextRelayId,
            )
        }
    }

    fun setPreAccelLbStrategy(strategy: PreAccelLbStrategy) {
        updateSettingsAndMaybeReload { it.copy(preaccelLbStrategy = strategy) }
    }

    fun togglePreAccelSkip443Native(skip: Boolean) {
        updateSettingsAndMaybeReload { it.copy(preaccelSkip443Native = skip) }
    }

    fun toggleDomesticDirect(enabled: Boolean) {
        updateSettingsAndMaybeReload { it.copy(domesticDirectEnabled = enabled) }
    }

    fun toggleBlockQuicUdp443(enabled: Boolean) {
        updateSettingsAndMaybeReload { it.copy(blockQuicUdp443 = enabled) }
    }

    fun toggleCustomRulesOnly(enabled: Boolean) {
        updateSettingsAndMaybeReload { it.copy(customRulesOnly = enabled) }
    }

    fun clearAllNodes() {
        cancelActiveSpeedTestInternal()
        scope.launch {
            vpnConfigMutex.withLock {
                configGeneration.incrementAndGet()
                val wasRunning = _state.value.vpnStatus.running
                if (wasRunning) {
                    activeMixedPort = 0
                    activeMixedSecret = ""
                    vpnController.stopVpn()
                }
                val clearedSettings = _state.value.settings.copy(
                    activeSingleNodeId = null,
                    lastVpnWasRunning = false,
                )
                withContext(Dispatchers.IO) {
                    db.clearAllNodes()
                    db.clearTempProbeConfig()
                    db.clearBootSnapshotAndRuntimeConfig()
                    db.saveSettings(clearedSettings)
                }
                _state.update {
                    it.copy(
                        settings = clearedSettings,
                        speedTestProgress = SpeedTestProgress(running = false),
                        vpnStatus = if (wasRunning) VpnRuntimeStatus(running = false, state = "stopped") else it.vpnStatus,
                    )
                }
                reloadInventoryFromDb()
                showToast("已清空节点库")
            }
        }
    }

    fun setTheme(theme: ThemePreference) {
        commitAppearance(_state.value.settings.copy(theme = theme))
    }

    /**
     * Live in-memory preview for appearance sliders (zero disk write, zero `:vpn` touch).
     */
    fun previewAppearance(newSettings: AppSettings) {
        _state.update { it.copy(settings = newSettings) }
    }

    /**
     * Persist appearance preferences strictly to `AppDatabase` without writing `vpn_boot_snapshot.json`
     * or reloading the `:vpn` process.
     */
    fun commitAppearance(newSettings: AppSettings) {
        _state.update { it.copy(settings = newSettings) }
        scope.launch {
            appearanceWriteMutex.withLock {
                withContext(Dispatchers.IO) {
                    db.saveSettings(newSettings)
                }
            }
            if (newSettings.wallpaperPresetId == "custom" &&
                _state.value.customWallpaperBitmap == null &&
                newSettings.customWallpaperFile.isNotBlank()
            ) {
                val loaded = WallpaperStorage.loadCustomWallpaperBitmap(appContext, newSettings.customWallpaperFile)
                if (loaded != null && _state.value.settings.customWallpaperFile == newSettings.customWallpaperFile) {
                    _state.update { it.copy(customWallpaperBitmap = loaded) }
                }
            }
        }
    }

    fun resetAppearanceDefaults() {
        scope.launch {
            appearanceWriteMutex.withLock {
                val defaults = AppSettings()
                val next = _state.value.settings.copy(
                    theme = defaults.theme,
                    themeScheduleMode = defaults.themeScheduleMode,
                    themeSolarCityId = defaults.themeSolarCityId,
                    themeLightStart = defaults.themeLightStart,
                    themeWarmDarkStart = defaults.themeWarmDarkStart,
                    themeMidnightStart = defaults.themeMidnightStart,
                    wallpaperPresetId = defaults.wallpaperPresetId,
                    customWallpaperFile = defaults.customWallpaperFile,
                    wallpaperBlurDp = defaults.wallpaperBlurDp,
                    wallpaperScrimAlpha = defaults.wallpaperScrimAlpha,
                    cardGlassAlpha = defaults.cardGlassAlpha,
                    navGlassAlpha = defaults.navGlassAlpha,
                )
                withContext(Dispatchers.IO) {
                    WallpaperStorage.clearCustomWallpapers(appContext)
                    db.saveSettings(next)
                }
                _state.update {
                    it.copy(
                        settings = next,
                        customWallpaperBitmap = null,
                        toastMessage = "已恢复默认外观",
                    )
                }
            }
        }
    }

    fun importCustomWallpaper(uri: Uri) {
        scope.launch {
            _state.update { it.copy(busy = true) }
            val imported = WallpaperStorage.importCustomWallpaper(appContext, uri)
            imported.fold(
                onSuccess = { fileName ->
                    val bitmap = WallpaperStorage.loadCustomWallpaperBitmap(appContext, fileName)
                    appearanceWriteMutex.withLock {
                        val next = _state.value.settings.copy(
                            wallpaperPresetId = "custom",
                            customWallpaperFile = fileName,
                        )
                        withContext(Dispatchers.IO) { db.saveSettings(next) }
                        _state.update {
                            it.copy(
                                busy = false,
                                settings = next,
                                customWallpaperBitmap = bitmap,
                                toastMessage = "自定义壁纸已生效",
                            )
                        }
                    }
                },
                onFailure = { err ->
                    _state.update {
                        it.copy(
                            busy = false,
                            toastMessage = "导入壁纸失败：${err.message ?: "请换一张图片重试"}",
                        )
                    }
                },
            )
        }
    }

    fun clearCustomWallpaper() {
        scope.launch {
            appearanceWriteMutex.withLock {
                withContext(Dispatchers.IO) {
                    WallpaperStorage.clearCustomWallpapers(appContext)
                }
                val next = _state.value.settings.copy(
                    wallpaperPresetId = if (_state.value.settings.wallpaperPresetId == "custom") {
                        "preset:midnight-star"
                    } else {
                        _state.value.settings.wallpaperPresetId
                    },
                    customWallpaperFile = "",
                )
                withContext(Dispatchers.IO) { db.saveSettings(next) }
                _state.update {
                    it.copy(
                        settings = next,
                        customWallpaperBitmap = null,
                        toastMessage = "已清除自定义壁纸",
                    )
                }
            }
        }
    }

    // ---- In-App Updates ----

    fun setAutoCheckUpdate(enabled: Boolean) {
        val next = _state.value.settings.copy(autoCheckUpdate = enabled)
        _state.update { it.copy(settings = next) }
        scope.launch {
            withContext(Dispatchers.IO) { db.saveSettings(next) }
        }
    }

    fun openUpdateDialog() {
        val st = _state.value.updateState
        if (st is UpdateUiState.Available || st is UpdateUiState.Downloading || st is UpdateUiState.ReadyToInstall) {
            _state.update { it.copy(showUpdateDialog = true) }
        } else {
            checkForUpdate(manual = true)
        }
    }

    fun dismissUpdateDialog() {
        _state.update { it.copy(showUpdateDialog = false) }
    }

    fun checkForUpdate(manual: Boolean) {
        updateCheckJob?.cancel()
        updateCheckJob = scope.launch {
            checkForUpdateInternal(manual = manual)
        }
    }

    private suspend fun checkForUpdateInternal(manual: Boolean) {
        if (manual) {
            _state.update { it.copy(updateState = UpdateUiState.Checking, showUpdateDialog = true) }
        }
        val status = vpnController.pollStatusIfRunning()
        syncCachedMixedFromStatus(status)
        val proxyPort = if (status.running) (status.mixedPort.takeIf { it > 0 } ?: activeMixedPort) else 0
        val proxySecret = if (status.running) status.mixedSecret.ifBlank { activeMixedSecret } else ""

        val res = updateManager.checkForUpdate(
            currentVersion = BuildConfig.VERSION_NAME,
            currentVersionCode = BuildConfig.VERSION_CODE,
            proxyPort = proxyPort,
            proxySecret = proxySecret,
        )

        val nowMs = System.currentTimeMillis()
        val updatedSettings = _state.value.settings.copy(lastUpdateCheckMs = nowMs)
        withContext(Dispatchers.IO) { db.saveSettings(updatedSettings) }
        _state.update { it.copy(settings = updatedSettings) }

        res.fold(
            onSuccess = { manifest ->
                if (manifest == null) {
                    _state.update {
                        it.copy(
                            updateState = if (manual) UpdateUiState.UpToDate(BuildConfig.VERSION_NAME) else UpdateUiState.Idle,
                            showUpdateDialog = manual,
                        )
                    }
                } else {
                    val ignored = !manual && updatedSettings.ignoredUpdateVersion == manifest.version
                    val cachedApkPath = withContext(Dispatchers.IO) {
                        updateManager.findVerifiedCachedApk(manifest)?.absolutePath
                    }
                    _state.update {
                        it.copy(
                            updateState = UpdateUiState.Available(
                                manifest = manifest,
                                downloadedApkPath = cachedApkPath,
                            ),
                            showUpdateDialog = if (manual) true else !ignored,
                        )
                    }
                }
            },
            onFailure = { err ->
                logStore.append("UPDATE", "Check failed: ${err.message}")
                if (manual) {
                    _state.update {
                        it.copy(
                            updateState = UpdateUiState.Error(
                                message = err.message ?: "检查更新失败，请检查网络连接",
                                manifest = null,
                            ),
                            showUpdateDialog = true,
                        )
                    }
                }
            },
        )
    }

    fun startUpdateDownload(manifest: AndroidUpdateManifest) {
        updateDownloadJob?.cancel()
        updateDownloadJob = scope.launch {
            _state.update {
                it.copy(
                    showUpdateDialog = true,
                    updateState = UpdateUiState.Downloading(
                        manifest = manifest,
                        downloadedBytes = 0L,
                        totalBytes = manifest.sizeBytes,
                    ),
                )
            }
            val status = vpnController.pollStatusIfRunning()
            syncCachedMixedFromStatus(status)
            val proxyPort = if (status.running) (status.mixedPort.takeIf { it > 0 } ?: activeMixedPort) else 0
            val proxySecret = if (status.running) status.mixedSecret.ifBlank { activeMixedSecret } else ""

            try {
                val res = updateManager.downloadAndVerifyApk(
                    manifest = manifest,
                    proxyPort = proxyPort,
                    proxySecret = proxySecret,
                    onProgress = { _, _ -> },
                    onChannelProgress = { downloaded, total, channelLabel, speedBps ->
                        _state.update { st ->
                            st.copy(
                                updateState = UpdateUiState.Downloading(
                                    manifest = manifest,
                                    downloadedBytes = downloaded,
                                    totalBytes = total,
                                    channelLabel = channelLabel,
                                    speedBytesPerSec = speedBps,
                                ),
                            )
                        }
                    },
                )
                res.fold(
                    onSuccess = { apkFile ->
                        logStore.append("UPDATE", "Verified APK ready: ${apkFile.name} (${apkFile.length()} B)")
                        _state.update {
                            it.copy(
                                showUpdateDialog = true,
                                updateState = UpdateUiState.ReadyToInstall(
                                    manifest = manifest,
                                    apkPath = apkFile.absolutePath,
                                ),
                            )
                        }
                    },
                    onFailure = { err ->
                        logStore.append("UPDATE", "APK download failed: ${err.message}")
                        _state.update {
                            it.copy(
                                showUpdateDialog = true,
                                updateState = UpdateUiState.Error(
                                    message = err.message ?: "下载安装包失败",
                                    manifest = manifest,
                                ),
                            )
                        }
                    },
                )
            } catch (ce: CancellationException) {
                _state.update {
                    it.copy(updateState = UpdateUiState.Available(manifest = manifest))
                }
                throw ce
            }
        }
    }

    fun cancelUpdateDownload() {
        updateManager.cancelActiveDownload()
        updateDownloadJob?.cancel()
        updateDownloadJob = null
        val cur = _state.value.updateState
        if (cur is UpdateUiState.Downloading) {
            _state.update {
                it.copy(
                    updateState = UpdateUiState.Available(manifest = cur.manifest),
                    toastMessage = "已取消下载更新",
                )
            }
        }
    }

    fun ignoreUpdateVersion(version: String) {
        val next = _state.value.settings.copy(ignoredUpdateVersion = version.trim())
        _state.update {
            it.copy(
                settings = next,
                showUpdateDialog = false,
                toastMessage = "已忽略版本 v${version.trim()}，后续仍可在设置中手动检查",
            )
        }
        scope.launch {
            withContext(Dispatchers.IO) { db.saveSettings(next) }
        }
    }

    fun canInstallPackages(): Boolean = updateManager.canRequestPackageInstalls()

    fun buildUnknownSourcesPermissionIntent(): Intent = updateManager.buildUnknownSourcesPermissionIntent()

    fun buildInstallApkIntent(apkPath: String): Intent = updateManager.buildInstallApkIntent(File(apkPath))

    fun setAutoStartOnBoot(enabled: Boolean) {
        updateSettingsOnly { it.copy(autoStartOnBoot = enabled) }
    }

    fun updatePerAppControl(mode: PerAppMode, packages: List<String>) {
        val clean = packages.filter { it.isNotBlank() && it != appContext.packageName }.distinct()
        updateSettingsOnly { it.copy(perAppMode = mode, perAppPackages = clean) }
        if (_state.value.vpnStatus.running) {
            showToast("分应用设置已保存，断开重连后生效")
        }
    }

    fun setProtectCatLinkDirect(enabled: Boolean) {
        updateSettingsAndMaybeReload(
            successToast = if (enabled) "已开启猫猫连线直连保护并热重载生效" else "已关闭猫猫连线直连保护并热重载生效",
        ) { it.copy(protectCatLinkDirect = enabled) }
    }

    fun setBypassDomesticApps(enabled: Boolean) {
        updateSettingsAndMaybeReload(
            successToast = if (enabled) "已开启国内常用 App 物理直连并热重载生效" else "已关闭国内常用 App 物理直连并热重载生效",
        ) { it.copy(bypassDomesticApps = enabled) }
    }

    fun setTunStack(stack: String) {
        val normalized = when (stack.trim().lowercase()) {
            "mixed" -> "mixed"
            "system" -> "system"
            else -> "gvisor"
        }
        val label = when (normalized) {
            "mixed" -> "Mixed"
            "system" -> "System"
            else -> "gVisor"
        }
        updateSettingsAndMaybeReload(
            successToast = "TUN 协议栈已切换为 $label 并热重载生效",
        ) { it.copy(tunStack = normalized) }
    }

    fun setLogLevel(level: String) {
        val normalized = when (level.trim().lowercase()) {
            "warning", "warn" -> "warning"
            "debug" -> "debug"
            else -> "info"
        }
        val label = when (normalized) {
            "warning" -> "Warning"
            "debug" -> "Debug"
            else -> "Info"
        }
        updateSettingsAndMaybeReload(
            successToast = "核心日志级别已切换为 $label",
        ) { it.copy(logLevel = normalized) }
    }

    fun setNodeChainDialer(nodeId: String, chainTarget: String?) {
        scope.launch {
            val cur = _state.value
            val node = cur.nodes.firstOrNull { it.id == nodeId } ?: return@launch
            val cleanTarget = chainTarget?.trim()?.takeIf { it.isNotEmpty() }
            if (cleanTarget != null) {
                if (cleanTarget == ProxyNodeRecord.encodeNodeChainTarget(nodeId)) {
                    showToast("不能将节点自身设为前置接力")
                    return@launch
                }
                if (wouldChainBindingCreateCycle(nodeId, cleanTarget, cur.nodes, cur.groups)) {
                    showToast("该前置设置会形成循环引用，已拦截")
                    return@launch
                }
                if (exceedsMaxExplicitChainHops(nodeId, cleanTarget, cur.nodes, cur.groups)) {
                    showToast("显式链式跳数不能超过 ${ConfigCompiler.MAX_EXPLICIT_CHAIN_DIALER_HOPS} 跳，已拦截")
                    return@launch
                }
            }
            val dbValue = cleanTarget ?: CHAIN_DIALER_CLEARED_SENTINEL
            withContext(Dispatchers.IO) {
                db.updateNodeChainDialer(nodeId, dbValue)
            }
            reloadInventoryFromDb()
            val label = if (cleanTarget == null) "已清除「${node.name}」的前置接力" else "已更新「${node.name}」前置接力"
            if (cur.vpnStatus.running) {
                cancelActiveSpeedTestInternal()
                reloadOrStopAfterInventoryMutation(
                    stoppedToast = label,
                    reloadedToast = "$label（已热重载）",
                )
            } else {
                showToast(label)
            }
        }
    }

    fun cloneNodeWithChain(sourceNodeId: String, chainTarget: String?, customName: String? = null) {
        scope.launch {
            val cur = _state.value
            val src = cur.nodes.firstOrNull { it.id == sourceNodeId } ?: return@launch
            val cleanTarget = chainTarget?.trim()?.takeIf { it.isNotEmpty() }
            val fp = src.fingerprint.ifBlank { NodeFingerprint.computeNodeFingerprint(src) }
            val shortHex = UUID.randomUUID().toString().replace("-", "").take(12)
            val newId = "node-clone-$shortHex"
            if (cleanTarget != null) {
                if (cleanTarget == ProxyNodeRecord.encodeNodeChainTarget(sourceNodeId)) {
                    showToast("不能将源节点自身设为前置接力")
                    return@launch
                }
                if (wouldChainBindingCreateCycle(sourceNodeId, cleanTarget, cur.nodes, cur.groups) ||
                    wouldChainBindingCreateCycle(newId, cleanTarget, cur.nodes, cur.groups)
                ) {
                    showToast("该前置设置会形成循环引用，已拦截")
                    return@launch
                }
                if (exceedsMaxExplicitChainHops(newId, cleanTarget, cur.nodes, cur.groups) ||
                    exceedsMaxExplicitChainHops(sourceNodeId, cleanTarget, cur.nodes, cur.groups)
                ) {
                    showToast("显式链式跳数不能超过 ${ConfigCompiler.MAX_EXPLICIT_CHAIN_DIALER_HOPS} 跳，已拦截")
                    return@launch
                }
            }
            val cloneKey = "$fp#id-${ShareBundleCodec.shortSha256Hex(newId, 12)}"
            val rawObj = runCatching { JSONObject(src.rawConfigJson) }.getOrNull()
            if (rawObj != null) {
                rawObj.remove("dialer-proxy")
                rawObj.remove("dialer_proxy")
            }
            val cloneName = customName?.trim()?.takeIf { it.isNotEmpty() }
                ?: "${src.name} · 链式副本"
            rawObj?.put("name", cloneName)
            val cloned = src.copy(
                id = newId,
                subId = LOCAL_CHAIN_CLONES_SUB_ID,
                name = cloneName,
                rawConfigJson = rawObj?.toString() ?: src.rawConfigJson,
                fingerprint = fp,
                chainDialerTarget = cleanTarget,
                cloneKey = cloneKey,
                lastLatencyMs = null,
                lastDownMbps = null,
                lastUpMbps = null,
            )
            withContext(Dispatchers.IO) {
                db.upsertSingleNode(cloned)
            }
            reloadInventoryFromDb()
            showToast("已创建链式副本「$cloneName」")
        }
    }

    private fun resolveNodeOutgoingChainTargets(
        node: ProxyNodeRecord,
        groupIdsByName: Map<String, List<String>>,
        nodeIdsByName: Map<String, List<String>>,
    ): List<String> {
        val structured = node.chainDialerTarget?.trim()
        if (!structured.isNullOrEmpty() && (structured.startsWith("node:") || structured.startsWith("group:"))) {
            return listOf(structured)
        }
        val legacyRaw = node.legacyRawDialerProxy()?.trim()?.takeIf { it.isNotEmpty() } ?: return emptyList()
        val out = ArrayList<String>()
        groupIdsByName[legacyRaw]?.forEach { gid -> out.add(ProxyNodeRecord.encodeGroupChainTarget(gid)) }
        nodeIdsByName[legacyRaw]?.forEach { nid -> out.add(ProxyNodeRecord.encodeNodeChainTarget(nid)) }
        return out
    }

    private fun wouldChainBindingCreateCycle(
        sourceNodeId: String,
        candidateTarget: String,
        allNodes: List<ProxyNodeRecord>,
        allGroups: List<MultiGroupRecord>,
    ): Boolean {
        val cleanSource = sourceNodeId.trim()
        val cleanCandidate = candidateTarget.trim()
        if (cleanCandidate.isEmpty()) return false
        if (cleanCandidate == ProxyNodeRecord.encodeNodeChainTarget(cleanSource)) return true

        val nodeById = allNodes.associateBy { it.id }
        val groupById = allGroups.associateBy { it.id }
        val groupIdsByName = HashMap<String, MutableList<String>>(allGroups.size)
        for (g in allGroups) {
            val gn = g.name.trim()
            if (gn.isNotEmpty()) {
                groupIdsByName.getOrPut(gn) { ArrayList() }.add(g.id)
            }
        }
        val nodeIdsByName = HashMap<String, MutableList<String>>(allNodes.size)
        for (n in allNodes) {
            val nn = n.name.trim()
            if (nn.isNotEmpty()) {
                nodeIdsByName.getOrPut(nn) { ArrayList() }.add(n.id)
            }
        }

        // Standard 3-color DFS over visitedNodes / visitedGroups (no artificial hop limit that
        // falsely rejects wide groups with >64 ordinary members).
        // color: 0 = unvisited, 1 = on active recursion stack, 2 = verified acyclic.
        val nodeColor = HashMap<String, Int>()
        val groupColor = HashMap<String, Int>()
        nodeColor[cleanSource] = 1

        fun dfsTarget(target: String): Boolean {
            val cur = target.trim()
            if (cur.startsWith("node:")) {
                val tid = cur.removePrefix("node:").trim()
                if (tid.isEmpty()) return false
                when (nodeColor[tid] ?: 0) {
                    1 -> return true
                    2 -> return false
                }
                nodeColor[tid] = 1
                val n = nodeById[tid]
                if (n != null) {
                    val outgoing = resolveNodeOutgoingChainTargets(n, groupIdsByName, nodeIdsByName)
                    for (next in outgoing) {
                        if (dfsTarget(next)) return true
                    }
                }
                nodeColor[tid] = 2
                return false
            } else if (cur.startsWith("group:")) {
                val gid = cur.removePrefix("group:").trim()
                if (gid.isEmpty()) return false
                when (groupColor[gid] ?: 0) {
                    1 -> return true
                    2 -> return false
                }
                groupColor[gid] = 1
                val g = groupById[gid]
                if (g != null) {
                    for (mid in g.memberNodeIds) {
                        if (dfsTarget(ProxyNodeRecord.encodeNodeChainTarget(mid))) return true
                    }
                    g.activeNodeId?.trim()?.takeIf { it.isNotEmpty() }?.let { aid ->
                        if (dfsTarget(ProxyNodeRecord.encodeNodeChainTarget(aid))) return true
                    }
                    g.fallbackPoolId?.trim()?.takeIf { it.isNotEmpty() }?.let { fbId ->
                        if (dfsTarget(ProxyNodeRecord.encodeGroupChainTarget(fbId))) return true
                    }
                }
                groupColor[gid] = 2
                return false
            }
            return false
        }

        return dfsTarget(cleanCandidate)
    }

    private fun exceedsMaxExplicitChainHops(
        sourceNodeId: String,
        candidateTarget: String,
        allNodes: List<ProxyNodeRecord>,
        allGroups: List<MultiGroupRecord>,
    ): Boolean {
        val cleanSource = sourceNodeId.trim()
        val cleanCandidate = candidateTarget.trim()
        if (cleanCandidate.isEmpty()) return false

        val nodeById = allNodes.associateBy { it.id }
        val groupById = allGroups.associateBy { it.id }
        val groupIdsByName = HashMap<String, MutableList<String>>(allGroups.size)
        for (g in allGroups) {
            val gn = g.name.trim()
            if (gn.isNotEmpty()) {
                groupIdsByName.getOrPut(gn) { ArrayList() }.add(g.id)
            }
        }
        val nodeIdsByName = HashMap<String, MutableList<String>>(allNodes.size)
        for (n in allNodes) {
            val nn = n.name.trim()
            if (nn.isNotEmpty()) {
                nodeIdsByName.getOrPut(nn) { ArrayList() }.add(n.id)
            }
        }

        val maxAllowed = ConfigCompiler.MAX_EXPLICIT_CHAIN_DIALER_HOPS

        fun computeNodeDepths(overrideSourceId: String?, overrideTarget: String?): Map<String, Int> {
            val nodeColor = HashMap<String, Int>()
            val groupColor = HashMap<String, Int>()
            val nodeDepthMemo = HashMap<String, Int>()
            val groupDepthMemo = HashMap<String, Int>()

            val solver = object {
                fun groupDepth(gid: String): Int {
                    groupDepthMemo[gid]?.let { return it }
                    if ((groupColor[gid] ?: 0) == 1) return maxAllowed + 1
                    val g = groupById[gid] ?: return 0
                    groupColor[gid] = 1
                    var best = 0
                    for (mid in g.memberNodeIds) {
                        val d = nodeDepth(mid)
                        if (d > best) best = d
                    }
                    g.activeNodeId?.trim()?.takeIf { it.isNotEmpty() }?.let { aid ->
                        val d = nodeDepth(aid)
                        if (d > best) best = d
                    }
                    g.fallbackPoolId?.trim()?.takeIf { it.isNotEmpty() }?.let { fbId ->
                        val d = groupDepth(fbId)
                        if (d > best) best = d
                    }
                    groupColor[gid] = 2
                    groupDepthMemo[gid] = best
                    return best
                }

                fun nodeDepth(nid: String): Int {
                    nodeDepthMemo[nid]?.let { return it }
                    if ((nodeColor[nid] ?: 0) == 1) return maxAllowed + 1
                    val outgoing = if (overrideSourceId != null && nid == overrideSourceId) {
                        if (overrideTarget.isNullOrBlank()) emptyList() else listOf(overrideTarget)
                    } else {
                        val n = nodeById[nid]
                        if (n != null) resolveNodeOutgoingChainTargets(n, groupIdsByName, nodeIdsByName) else emptyList()
                    }
                    if (outgoing.isEmpty()) {
                        nodeColor[nid] = 2
                        nodeDepthMemo[nid] = 0
                        return 0
                    }
                    nodeColor[nid] = 1
                    var maxChild = 0
                    for (edge in outgoing) {
                        val cur = edge.trim()
                        val childDepth = when {
                            cur.startsWith("node:") -> {
                                val tid = cur.removePrefix("node:").trim()
                                if (tid.isNotEmpty()) nodeDepth(tid) else 0
                            }
                            cur.startsWith("group:") -> {
                                val gid = cur.removePrefix("group:").trim()
                                if (gid.isNotEmpty()) groupDepth(gid) else 0
                            }
                            else -> 0
                        }
                        if (childDepth > maxChild) maxChild = childDepth
                    }
                    val total = 1 + maxChild
                    nodeColor[nid] = 2
                    nodeDepthMemo[nid] = total
                    return total
                }
            }

            if (overrideSourceId != null) {
                solver.nodeDepth(overrideSourceId)
            }
            for (n in allNodes) {
                solver.nodeDepth(n.id)
            }
            return nodeDepthMemo
        }

        val beforeDepths = computeNodeDepths(overrideSourceId = null, overrideTarget = null)
        val afterDepths = computeNodeDepths(overrideSourceId = cleanSource, overrideTarget = cleanCandidate)
        if ((afterDepths[cleanSource] ?: 0) > maxAllowed) {
            return true
        }
        for ((nid, newDepth) in afterDepths) {
            if (newDepth > maxAllowed && newDepth > (beforeDepths[nid] ?: 0)) {
                return true
            }
        }
        return false
    }

    private fun fetchControllerConnections(restPort: Int, restSecret: String): List<ActiveConnectionInfo> {
        if (restPort !in 1..65535 || restSecret.isBlank()) return emptyList()
        val req = Request.Builder()
            .url("http://127.0.0.1:$restPort/connections")
            .header("Authorization", "Bearer $restSecret")
            .get()
            .build()
        return runCatching {
            controllerHttpClient.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return@use emptyList()
                val root = JSONObject(resp.body?.string().orEmpty())
                val arr = root.optJSONArray("connections") ?: return@use emptyList()
                val out = ArrayList<ActiveConnectionInfo>(arr.length())
                for (i in 0 until arr.length()) {
                    val item = arr.optJSONObject(i) ?: continue
                    val id = item.optString("id", "").trim()
                    if (id.isEmpty()) continue
                    val chainsArr = item.optJSONArray("chains")
                    val chains = ArrayList<String>()
                    if (chainsArr != null) {
                        for (j in 0 until chainsArr.length()) {
                            val c = chainsArr.optString(j, "").trim()
                            if (c.isNotEmpty()) chains.add(c)
                        }
                    }
                    out.add(ActiveConnectionInfo(id = id, chains = chains))
                }
                out
            }
        }.getOrDefault(emptyList())
    }

    private fun closeControllerConnection(restPort: Int, restSecret: String, connId: String): Boolean {
        if (restPort !in 1..65535 || restSecret.isBlank() || connId.isBlank()) return false
        val encId = URLEncoder.encode(connId, "UTF-8").replace("+", "%20")
        val req = Request.Builder()
            .url("http://127.0.0.1:$restPort/connections/$encId")
            .header("Authorization", "Bearer $restSecret")
            .delete()
            .build()
        return runCatching {
            controllerHttpClient.newCall(req).execute().use { resp -> resp.isSuccessful }
        }.getOrDefault(false)
    }

    fun deleteNode(nodeId: String) {
        scope.launch {
            val prev = _state.value
            val wasRunning = prev.vpnStatus.running
            val wasActiveSingle = prev.settings.routeMode == RouteMode.SINGLE &&
                prev.settings.activeSingleNodeId == nodeId
            val wasInActiveGroup = prev.settings.routeMode == RouteMode.GROUP &&
                prev.groups.firstOrNull { it.id == prev.settings.activeGroupId }?.let { g ->
                    g.activeNodeId == nodeId || g.memberNodeIds.contains(nodeId)
                } == true
            val wasInAnyGroup = prev.groups.any { g ->
                g.activeNodeId == nodeId || g.memberNodeIds.contains(nodeId)
            }
            val deletedNodeName = prev.nodes.firstOrNull { it.id == nodeId }?.name?.trim()?.takeIf { it.isNotEmpty() }
            val wasReferencedAsFront = prev.nodes.any { n ->
                n.id != nodeId && (
                    n.parsedChainDialerNodeId() == nodeId ||
                        (deletedNodeName != null && n.legacyRawDialerProxy() == deletedNodeName)
                    )
            }

            val cleanedRefs = withContext(Dispatchers.IO) { db.deleteNodeWithChainCleanup(nodeId) }
            reloadInventoryFromDb()

            if (wasRunning) {
                val after = _state.value
                if (after.nodes.none { it.enabled } ||
                    wasActiveSingle ||
                    wasInActiveGroup ||
                    wasInAnyGroup ||
                    wasReferencedAsFront ||
                    cleanedRefs > 0
                ) {
                    cancelActiveSpeedTestInternal()
                    reloadOrStopAfterInventoryMutation(
                        stoppedToast = "已删除最后一个可用节点，隧道已自动断开",
                        reloadedToast = "节点已删除并同步更新路线",
                    )
                }
            }
        }
    }

    fun deleteMultiGroup(groupId: String) {
        val cleanGroupId = groupId.trim()
        if (cleanGroupId.isEmpty()) return
        scope.launch {
            val prev = _state.value
            val targetGroup = prev.groups.firstOrNull { it.id == cleanGroupId } ?: return@launch
            val wasRunning = prev.vpnStatus.running
            val wasActiveGroup = prev.settings.routeMode == RouteMode.GROUP &&
                prev.settings.activeGroupId == cleanGroupId

            val (clearedChainNodes, clearedFallbackGroups) = withContext(Dispatchers.IO) {
                db.deleteGroupWithChainCleanup(cleanGroupId)
            }
            reloadInventoryFromDb()

            val detail = buildString {
                append("已删除多选组「").append(targetGroup.name).append("」")
                if (clearedChainNodes > 0) {
                    append("（已解除 ").append(clearedChainNodes).append(" 个节点的链式前置引用）")
                } else if (clearedFallbackGroups > 0) {
                    append("（已清理 ").append(clearedFallbackGroups).append(" 个组的兜底引用）")
                }
            }

            if (wasRunning) {
                val shouldReload = wasActiveGroup ||
                    targetGroup.independentRouting ||
                    clearedChainNodes > 0 ||
                    clearedFallbackGroups > 0
                if (shouldReload) {
                    cancelActiveSpeedTestInternal()
                    reloadOrStopAfterInventoryMutation(
                        stoppedToast = "$detail，当前无可用路线已自动断开",
                        reloadedToast = "$detail，隧道已热重载",
                    )
                } else {
                    showToast(detail)
                }
            } else {
                showToast(detail)
            }
        }
    }

    fun deleteRelay(relayId: String) {
        scope.launch {
            val prev = _state.value
            val wasRunning = prev.vpnStatus.running
            val wasPreAccelEnabled = prev.settings.preaccelEnabled
            val wasActiveRelay = prev.settings.preaccelActiveRelayId == relayId
            val wasEnabledRelay = prev.relays.any { it.id == relayId && it.enabled }

            withContext(Dispatchers.IO) { db.deleteRelay(relayId) }
            reloadInventoryFromDb()

            val after = _state.value
            val noEnabledRelaysLeft = after.relays.none { it.enabled }
            if (wasRunning && wasPreAccelEnabled && (noEnabledRelaysLeft || wasActiveRelay || wasEnabledRelay)) {
                val toast = if (noEnabledRelaysLeft) {
                    "已删除最后一个国内中转，国内提速已自动关闭并重载"
                } else {
                    "国内中转已更新，隧道已自动重载"
                }
                cancelActiveSpeedTestInternal()
                reloadOrStopAfterInventoryMutation(
                    stoppedToast = "当前无可用节点，隧道已自动断开",
                    reloadedToast = toast,
                )
            } else if (wasPreAccelEnabled && noEnabledRelaysLeft) {
                showToast("已删除最后一个国内中转，已自动关闭国内提速")
            }
        }
    }

    private suspend fun reloadOrStopAfterInventoryMutation(
        stoppedToast: String,
        reloadedToast: String?,
    ) {
        vpnConfigMutex.withLock {
            configGeneration.incrementAndGet()
            val cur = _state.value
            if (!cur.vpnStatus.running) return@withLock

            if (cur.nodes.none { it.enabled }) {
                activeMixedPort = 0
                activeMixedSecret = ""
                val stoppedSettings = cur.settings.copy(
                    activeSingleNodeId = null,
                    lastVpnWasRunning = false,
                )
                withContext(Dispatchers.IO) {
                    db.clearTempProbeConfig()
                    db.clearBootSnapshotAndRuntimeConfig()
                    db.saveSettings(stoppedSettings)
                }
                vpnController.stopVpn()
                logStore.append("UI", "Stopped VPN after deleting last available node")
                _state.update {
                    it.copy(
                        settings = stoppedSettings,
                        vpnStatus = VpnRuntimeStatus(running = false, state = "stopped"),
                        toastMessage = stoppedToast,
                    )
                }
                return@withLock
            }

            val reloadMsg = withContext(Dispatchers.IO) {
                runCatching {
                    val (mixedPort, mixedSecret) = resolveLocalMixedCredentials(cur.vpnStatus, forceNew = false)
                    val compiled = ConfigCompiler.compile(
                        settings = cur.settings,
                        nodes = cur.nodes,
                        groups = cur.groups,
                        relays = cur.relays,
                        localMixedPort = mixedPort,
                        localMixedSecret = mixedSecret,
                    )
                    activeMixedPort = compiled.localMixedPort
                    activeMixedSecret = compiled.localMixedSecret
                    val cfgFile = db.writeRuntimeConfigAtomically(compiled.yaml)
                    db.clearTempProbeConfig()
                    db.writeBootSnapshotAtomically(
                        configPath = cfgFile.absolutePath,
                        settings = cur.settings,
                        activeNodeName = compiled.activeGroupOrNodeName,
                        activeNodeCount = compiled.activeNodeCount,
                        wasRunning = true,
                        controllerGroupName = compiled.controllerGroupName,
                        tunMtu = compiled.effectiveTunMtu,
                        routeMode = cur.settings.routeMode.wireValue,
                    )
                    vpnController.reloadVpn(
                        configPath = cfgFile.absolutePath,
                        activeNodeName = compiled.activeGroupOrNodeName,
                        activeNodeCount = compiled.activeNodeCount,
                        controllerGroupName = compiled.controllerGroupName,
                        tunMtu = compiled.effectiveTunMtu,
                        routeMode = cur.settings.routeMode.wireValue,
                    )
                }.getOrElse { "ERR:${it.message}" }
            }

            if (reloadMsg == "OK") {
                val st = vpnController.pollStatusIfRunning()
                syncCachedMixedFromStatus(st)
                _state.update {
                    it.copy(
                        vpnStatus = st,
                        toastMessage = reloadedToast ?: it.toastMessage,
                    )
                }
            } else if (reloadMsg != "OK_NOT_RUNNING") {
                showToast("状态同步提示：$reloadMsg")
            }
        }
    }

    private fun updateSettingsOnly(transform: (AppSettings) -> AppSettings) {
        scope.launch {
            vpnConfigMutex.withLock {
                configGeneration.incrementAndGet()
                val cur = _state.value
                val next = transform(cur.settings)
                withContext(Dispatchers.IO) {
                    db.saveSettings(next)
                    val cfgPath = File(appContext.filesDir, AppDatabase.RUNTIME_CONFIG_FILENAME).absolutePath
                    db.writeBootSnapshotAtomically(
                        configPath = cfgPath,
                        settings = next,
                        activeNodeName = cur.vpnStatus.activeNodeName,
                        activeNodeCount = cur.vpnStatus.activeNodeCount,
                        wasRunning = cur.vpnStatus.running,
                        controllerGroupName = cur.vpnStatus.controllerGroupName.ifBlank { cur.vpnStatus.activeNodeName },
                        tunMtu = cur.vpnStatus.tunMtu,
                        routeMode = next.routeMode.wireValue,
                    )
                }
                _state.update { it.copy(settings = next) }
            }
        }
    }

    private fun updateSettingsAndMaybeReload(
        successToast: String? = null,
        transform: (AppSettings) -> AppSettings,
    ) {
        cancelActiveSpeedTestInternal()
        scope.launch {
            vpnConfigMutex.withLock {
                configGeneration.incrementAndGet()
                val cur = _state.value
                val next = transform(cur.settings)
                _state.update { it.copy(settings = next) }
                val liveStatus = vpnController.pollStatusIfRunning()
                syncCachedMixedFromStatus(liveStatus)
                val reloadMsg = withContext(Dispatchers.IO) {
                    db.saveSettings(next)
                    if (!liveStatus.running) {
                        if (cur.nodes.any { it.enabled }) {
                            runCatching {
                                val (mixedPort, mixedSecret) = resolveLocalMixedCredentials(liveStatus, forceNew = false)
                                val compiled = ConfigCompiler.compile(
                                    settings = next,
                                    nodes = cur.nodes,
                                    groups = cur.groups,
                                    relays = cur.relays,
                                    localMixedPort = mixedPort,
                                    localMixedSecret = mixedSecret,
                                )
                                activeMixedPort = compiled.localMixedPort
                                activeMixedSecret = compiled.localMixedSecret
                                val cfgFile = db.writeRuntimeConfigAtomically(compiled.yaml)
                                db.writeBootSnapshotAtomically(
                                    configPath = cfgFile.absolutePath,
                                    settings = next,
                                    activeNodeName = compiled.activeGroupOrNodeName,
                                    activeNodeCount = compiled.activeNodeCount,
                                    wasRunning = false,
                                    controllerGroupName = compiled.controllerGroupName,
                                    tunMtu = compiled.effectiveTunMtu,
                                    routeMode = next.routeMode.wireValue,
                                )
                            }
                        }
                        return@withContext null
                    }
                    if (cur.nodes.none { it.enabled }) return@withContext null
                    runCatching {
                        val (mixedPort, mixedSecret) = resolveLocalMixedCredentials(liveStatus, forceNew = false)
                        val compiled = ConfigCompiler.compile(
                            settings = next,
                            nodes = cur.nodes,
                            groups = cur.groups,
                            relays = cur.relays,
                            localMixedPort = mixedPort,
                            localMixedSecret = mixedSecret,
                        )
                        activeMixedPort = compiled.localMixedPort
                        activeMixedSecret = compiled.localMixedSecret
                        val cfgFile = db.writeRuntimeConfigAtomically(compiled.yaml)
                        db.writeBootSnapshotAtomically(
                            configPath = cfgFile.absolutePath,
                            settings = next,
                            activeNodeName = compiled.activeGroupOrNodeName,
                            activeNodeCount = compiled.activeNodeCount,
                            wasRunning = true,
                            controllerGroupName = compiled.controllerGroupName,
                            tunMtu = compiled.effectiveTunMtu,
                            routeMode = next.routeMode.wireValue,
                        )
                        vpnController.reloadVpn(
                            configPath = cfgFile.absolutePath,
                            activeNodeName = compiled.activeGroupOrNodeName,
                            activeNodeCount = compiled.activeNodeCount,
                            controllerGroupName = compiled.controllerGroupName,
                            tunMtu = compiled.effectiveTunMtu,
                            routeMode = next.routeMode.wireValue,
                        )
                    }.getOrElse { "ERR:${it.message}" }
                }
                if (reloadMsg != null && reloadMsg != "OK" && reloadMsg != "OK_NOT_RUNNING") {
                    showToast("热切换提示：$reloadMsg")
                } else if (reloadMsg == "OK") {
                    val st = vpnController.pollStatusIfRunning()
                    syncCachedMixedFromStatus(st)
                    _state.update {
                        it.copy(
                            vpnStatus = st,
                            toastMessage = successToast ?: it.toastMessage,
                        )
                    }
                } else if (!liveStatus.running && !successToast.isNullOrBlank()) {
                    showToast("$successToast（下次连接生效）")
                }
            }
        }
    }

    // ---- Sync, QR, Clipboard (on-demand only!), Subscription URL, File Import & Relay Box ----

    /**
     * Explicitly invoked ONLY when the user taps "从剪贴板识别" (NEVER called silently on launch/resume).
     */
    fun importFromClipboardOnDemand() {
        val cm = appContext.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
        val text = cm?.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(appContext)?.toString()?.trim()
        if (text.isNullOrBlank()) {
            showToast("剪贴板为空")
            return
        }
        handleScannedOrPastedText(text, sourceLabel = "剪贴板")
    }

    fun handleScannedOrPastedText(raw: String, sourceLabel: String = "扫码") {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return

        // 1. CatCloud encrypted sync URI (`catcloud://sync/v1?...#k=...` / `catcloud-sync://`)
        if (trimmed.startsWith("catcloud://sync", true) || trimmed.startsWith("catcloud-sync://", true)) {
            handleSyncUri(trimmed)
            return
        }

        // Any non-PUSH scan/paste clears pending relay-box push target to prevent accidental push later
        _state.update { it.copy(pendingPushRelayBoxId = null) }

        // 2. One-click subscription install URI (`clash://install-config?url=...` / `catcloud://install-config?url=...`)
        val installSubUrl = extractInstallConfigSubscriptionUrl(trimmed)
        if (!installSubUrl.isNullOrBlank()) {
            importSubscriptionUrl(installSubUrl, sourceLabel = sourceLabel)
            return
        }

        // 3. Direct single-line `http://` or `https://` subscription URL
        if (isSingleLineHttpUrl(trimmed)) {
            importSubscriptionUrl(trimmed, sourceLabel = sourceLabel)
            return
        }

        // 4. Domestic `:443` relay bundle (`mmrelay://v1/...` or mmrelay JSON)
        if (trimmed.startsWith("mmrelay://v1/", true) || trimmed.contains("\"mmrelay/v1\"")) {
            scope.launch {
                val res = withContext(Dispatchers.IO) {
                    runCatching {
                        val relays = ShareBundleCodec.decodeMmRelayInput(trimmed)
                        db.upsertRelaysDedup(relays)
                    }
                }
                res.fold(
                    onSuccess = { count ->
                        reloadInventoryFromDb()
                        showToast("已导入 $count 条国内提速中转线路")
                    },
                    onFailure = { showToast("中转解析失败：${it.message}") },
                )
            }
            return
        }

        // 5. Standard proxy URIs / Base64 / Clash YAML
        scope.launch {
            val res = withContext(Dispatchers.IO) {
                runCatching {
                    val parsed = ShareBundleCodec.parseTextImport(trimmed, subId = sourceLabel)
                    require(parsed.isNotEmpty()) { "未识别到可导入的代理节点、订阅链接或同步码" }
                    db.upsertNodesDedup(parsed).first
                }
            }
            res.fold(
                onSuccess = { count ->
                    reloadInventoryFromDb()
                    showToast("已从${sourceLabel}导入 $count 个节点")
                },
                onFailure = { showToast("${it.message}") },
            )
        }
    }

    fun importSubscriptionUrl(rawUrl: String, sourceLabel: String = "订阅链接") {
        _state.update { it.copy(pendingPushRelayBoxId = null) }
        val cleanUrl = rawUrl.trim()
        val parsedHttpUrl = cleanUrl.toHttpUrlOrNull()
        if (parsedHttpUrl == null ||
            (parsedHttpUrl.scheme != "http" && parsedHttpUrl.scheme != "https") ||
            parsedHttpUrl.host.isBlank()
        ) {
            showToast("订阅链接格式无效，仅支持 http:// 或 https://")
            return
        }

        scope.launch {
            _state.update { it.copy(busy = true) }
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    val status = vpnController.pollStatusIfRunning()
                    syncCachedMixedFromStatus(status)
                    val subId = "sub-${parsedHttpUrl.host.lowercase()}"

                    val (primaryBytes, primaryViaProxy) = fetchSubscriptionWithProxyFallback(
                        url = cleanUrl,
                        status = status,
                        userAgent = PRIMARY_SUBSCRIPTION_UA,
                    )
                    var viaProxy = primaryViaProxy
                    var parsedNodes = ShareBundleCodec.parseTextImport(
                        primaryBytes.toString(Charsets.UTF_8),
                        subId = subId,
                    )

                    if (parsedNodes.isEmpty()) {
                        logStore.append("SUB", "Primary UA returned 0 nodes for ${parsedHttpUrl.host}; retrying with fallback UA")
                        val fallbackAttempt = runCatching {
                            fetchSubscriptionWithProxyFallback(
                                url = cleanUrl,
                                status = status,
                                userAgent = FALLBACK_SUBSCRIPTION_UA,
                            )
                        }.getOrNull()
                        if (fallbackAttempt != null) {
                            val (fallbackBytes, fallbackViaProxy) = fallbackAttempt
                            val fallbackNodes = ShareBundleCodec.parseTextImport(
                                fallbackBytes.toString(Charsets.UTF_8),
                                subId = subId,
                            )
                            if (fallbackNodes.isNotEmpty()) {
                                parsedNodes = fallbackNodes
                                viaProxy = fallbackViaProxy
                            }
                        }
                    }

                    require(parsedNodes.isNotEmpty()) { "订阅拉取成功，但未识别到有效节点" }
                    val count = db.upsertNodesDedup(parsedNodes).first
                    Pair(count, viaProxy)
                }
            }
            result.fold(
                onSuccess = { (count, viaProxy) ->
                    reloadInventoryFromDb()
                    logStore.append("SUB", "Imported $count nodes from ${parsedHttpUrl.host} (viaProxy=$viaProxy)")
                    val msg = if (viaProxy) {
                        "已通过代理通道从${sourceLabel}导入 $count 个节点"
                    } else {
                        "已从${sourceLabel}导入 $count 个节点"
                    }
                    _state.update { it.copy(busy = false, toastMessage = msg) }
                },
                onFailure = { err ->
                    logStore.append("SUB", "Subscription fetch failed (${parsedHttpUrl.host}): ${err.message}")
                    _state.update {
                        it.copy(busy = false, toastMessage = "订阅拉取失败：${err.message ?: "请检查网络或先开启连接"}")
                    }
                },
            )
        }
    }

    private fun fetchSubscriptionWithProxyFallback(
        url: String,
        status: VpnRuntimeStatus,
        userAgent: String,
    ): Pair<ByteArray, Boolean> {
        val directAttempt = runCatching {
            fetchSubscriptionBytes(url = url, userAgent = userAgent)
        }
        if (directAttempt.isSuccess) {
            return directAttempt.getOrThrow() to false
        }
        val fallbackPort = status.mixedPort.takeIf { it > 0 } ?: activeMixedPort
        val fallbackSecret = status.mixedSecret.ifBlank { activeMixedSecret }
        if (status.running && fallbackPort > 0) {
            return fetchSubscriptionBytes(
                url = url,
                proxyPort = fallbackPort,
                proxySecret = fallbackSecret,
                userAgent = userAgent,
            ) to true
        }
        throw directAttempt.exceptionOrNull() ?: IOException("订阅拉取失败")
    }

    private fun fetchSubscriptionBytes(
        url: String,
        proxyPort: Int = 0,
        proxySecret: String = "",
        userAgent: String = PRIMARY_SUBSCRIPTION_UA,
    ): ByteArray {
        val builder = OkHttpClient.Builder()
            .connectTimeout(SUBSCRIPTION_TIMEOUT_SEC, TimeUnit.SECONDS)
            .readTimeout(SUBSCRIPTION_TIMEOUT_SEC, TimeUnit.SECONDS)
            .writeTimeout(SUBSCRIPTION_TIMEOUT_SEC, TimeUnit.SECONDS)
            .followRedirects(true)
            .followSslRedirects(true)
        if (proxyPort > 0) {
            builder.proxy(Proxy(Proxy.Type.HTTP, InetSocketAddress("127.0.0.1", proxyPort)))
            if (proxySecret.isNotBlank()) {
                builder.proxyAuthenticator { _, response ->
                    if (response.request.header("Proxy-Authorization") != null) {
                        return@proxyAuthenticator null
                    }
                    val credential = Credentials.basic(LOCAL_MIXED_AUTH_USER, proxySecret)
                    response.request.newBuilder()
                        .header("Proxy-Authorization", credential)
                        .build()
                }
            }
        }
        val client = builder.build()
        val req = Request.Builder()
            .url(url)
            .header("User-Agent", userAgent)
            .header("Accept", "*/*")
            .get()
            .build()
        client.newCall(req).execute().use { resp ->
            if (!resp.isSuccessful) {
                throw IOException("HTTP ${resp.code}")
            }
            val body = resp.body ?: throw IOException("订阅响应为空")
            val contentLength = body.contentLength()
            if (contentLength > MAX_SUBSCRIPTION_BYTES) {
                throw SecurityException("订阅内容超过 16 MiB 安全上限")
            }
            body.byteStream().use { ins ->
                val out = ByteArrayOutputStream()
                val buf = ByteArray(8192)
                var total = 0
                while (true) {
                    val n = ins.read(buf)
                    if (n < 0) break
                    total += n
                    if (total > MAX_SUBSCRIPTION_BYTES) {
                        throw SecurityException("订阅内容超过 16 MiB 安全上限")
                    }
                    out.write(buf, 0, n)
                }
                return out.toByteArray()
            }
        }
    }

    private fun handleSyncUri(uriText: String) {
        scope.launch {
            val parsed = try {
                SyncCrypto.parseSyncUri(uriText)
            } catch (ce: CancellationException) {
                throw ce
            } catch (err: Throwable) {
                _state.update { st -> st.copy(pendingPushRelayBoxId = null) }
                logStore.append("SYNC", SyncDiagnostics.formatSanitizedLogLine("parse_uri", err))
                showToast(SyncDiagnostics.formatUserFacingMessage(err, "同步码校验失败"))
                return@launch
            }
            if (parsed.role != SyncRole.PUSH) {
                _state.update { it.copy(pendingPushRelayBoxId = null) }
            }
            when (parsed.role) {
                SyncRole.PULL, SyncRole.RELAY_URL -> {
                    if (!syncOperationInFlight.compareAndSet(false, true)) {
                        return@launch
                    }
                    _state.update { it.copy(busy = true) }
                    try {
                        val pulled = syncClient.pullBySyncUri(parsed)
                        logStore.append(
                            "SYNC",
                            "Pulled sync bundle fp=${pulled.zipFpHex16} nodes=${pulled.preview.nodes.size} relays=${pulled.preview.relays.size} groups=${pulled.preview.groupsDoc?.groups?.size ?: 0}",
                        )
                        val bundle = storePendingImportBundle(
                            zipBytes = pulled.zipBytes,
                            zipFpHex16 = pulled.zipFpHex16,
                            preview = pulled.preview,
                            sourceLabel = pulled.sourceBaseUrl,
                        )
                        _state.update {
                            it.copy(
                                busy = false,
                                pendingImportBundle = bundle,
                            )
                        }
                    } catch (ce: CancellationException) {
                        _state.update { it.copy(busy = false) }
                        throw ce
                    } catch (err: Throwable) {
                        logStore.append("SYNC", SyncDiagnostics.formatSanitizedLogLine("pull_uri", err))
                        _state.update {
                            it.copy(
                                busy = false,
                                toastMessage = SyncDiagnostics.formatUserFacingMessage(err, "拉取同步失败"),
                            )
                        }
                    } finally {
                        syncOperationInFlight.set(false)
                    }
                }
                SyncRole.PUSH -> {
                    pushCurrentOrRelayBoxToDesktop(parsed)
                }
                SyncRole.FILE_KEY -> {
                    val pendingId = _state.value.pendingCcsyncId
                    val pendingCcsync = pendingId?.let { pendingCcsyncBytesById[it] }
                    if (pendingCcsync == null) {
                        showToast("请先选择对应的 .ccsync 离线加密文件，再扫描密钥二维码")
                        return@launch
                    }
                    decryptPendingCcsync(pendingCcsync, fileKeyUri = parsed, password = null)
                }
            }
        }
    }

    fun pullWithSixDigitPin(host: String, port: Int, pin: String) {
        scope.launch {
            _state.update { it.copy(busy = true, pendingPushRelayBoxId = null) }
            try {
                val pulled = syncClient.pullWithPin(host, port, pin)
                logStore.append(
                    "SYNC",
                    "PIN pull success fp=${pulled.zipFpHex16} nodes=${pulled.preview.nodes.size} groups=${pulled.preview.groupsDoc?.groups?.size ?: 0}",
                )
                val bundle = storePendingImportBundle(
                    zipBytes = pulled.zipBytes,
                    zipFpHex16 = pulled.zipFpHex16,
                    preview = pulled.preview,
                    sourceLabel = "配对码 (${pulled.sourceBaseUrl})",
                )
                _state.update {
                    it.copy(
                        busy = false,
                        pendingImportBundle = bundle,
                    )
                }
            } catch (ce: CancellationException) {
                _state.update { it.copy(busy = false) }
                throw ce
            } catch (err: Throwable) {
                logStore.append("SYNC", SyncDiagnostics.formatSanitizedLogLine("pull_pin", err))
                _state.update {
                    it.copy(
                        busy = false,
                        toastMessage = SyncDiagnostics.formatUserFacingMessage(err, "配对码拉取失败"),
                    )
                }
            }
        }
    }

    private fun pushCurrentOrRelayBoxToDesktop(parsedPushUri: ParsedSyncUri) {
        scope.launch {
            _state.update { it.copy(busy = true) }
            val cur = _state.value
            try {
                val endpoint = withContext(Dispatchers.IO) {
                    val payloadZip: ByteArray = if (cur.pendingPushRelayBoxId != null) {
                        db.readRelayBoxPayload(cur.pendingPushRelayBoxId)
                            ?: throw IllegalStateException("随身接力箱中找不到目标包裹")
                    } else {
                        val activeGroupName = cur.groups.firstOrNull { it.id == cur.settings.activeGroupId }?.name
                        val syncPrefs = ShareBundleCodec.buildSyncPrefsBundle(cur.settings, cur.relays)
                        ShareBundleCodec.exportShareBundleZip(
                            name = "CatCloud-Android-Export",
                            nodes = cur.nodes,
                            relays = cur.relays,
                            groups = cur.groups,
                            activeGroupName = activeGroupName,
                            routeMode = cur.settings.routeMode.wireValue,
                            syncPrefs = syncPrefs,
                        ).first
                    }
                    syncClient.pushBySyncUri(parsedPushUri, payloadZip)
                }
                logStore.append("SYNC", "Pushed encrypted bundle to $endpoint")
                _state.update {
                    it.copy(
                        busy = false,
                        pendingPushRelayBoxId = null,
                        toastMessage = "已端到端加密推送到对方设备，请在电脑端确认导入",
                    )
                }
            } catch (ce: CancellationException) {
                _state.update { it.copy(busy = false, pendingPushRelayBoxId = null) }
                throw ce
            } catch (err: Throwable) {
                logStore.append("SYNC", SyncDiagnostics.formatSanitizedLogLine("push_uri", err))
                _state.update {
                    it.copy(
                        busy = false,
                        pendingPushRelayBoxId = null,
                        toastMessage = SyncDiagnostics.formatUserFacingMessage(err, "推送失败"),
                    )
                }
            }
        }
    }

    fun confirmImportPendingBundle(
        alsoSaveToRelayBox: Boolean,
        overwriteExistingConfig: Boolean = false,
    ) {
        if (_state.value.busy) return
        val pending = _state.value.pendingImportBundle ?: return
        val zipBytes = pendingZipBytesById[pending.pendingId]
        scope.launch {
            _state.update { it.copy(busy = true) }
            val res = withContext(Dispatchers.IO) {
                runCatching {
                    val wasEmptyInventory = db.listNodes().isEmpty() && db.listGroups().isEmpty()
                    val syncUpsert = db.upsertNodesForSync(pending.preview.nodes)
                    val relayCount = if (pending.preview.relays.isNotEmpty()) {
                        db.upsertRelaysDedup(pending.preview.relays)
                    } else 0
                    var groupMsg = ""
                    var chainMsg = ""
                    var prefsMsg = ""
                    var adoptedSettings: AppSettings? = null
                    var workingSettings = db.loadSettings()

                    // Apply whitelisted portable network preferences (never touches theme/wallpaper/paths)
                    pending.preview.syncPrefsBundle?.let { prefsBundle ->
                        val curRelays = db.listRelays()
                        val prefsRes = ShareBundleCodec.applyImportedSyncPrefs(
                            current = workingSettings,
                            prefs = prefsBundle,
                            relays = curRelays,
                        )
                        if (prefsRes.updatedRelays.isNotEmpty() && prefsRes.matchedActiveRelayId != null) {
                            db.upsertRelaysDedup(prefsRes.updatedRelays)
                        }
                        if (prefsRes.changed) {
                            workingSettings = prefsRes.settings
                            db.saveSettings(workingSettings)
                            adoptedSettings = workingSettings
                            prefsMsg = "，同步网络偏好 ${prefsRes.updatedFields.size} 项"
                        }
                    }

                    var finalGroups = db.listGroups()
                    pending.preview.groupsDoc?.let { gDoc ->
                        val merged = ShareBundleCodec.mergeImportedGroups(
                            existingGroups = finalGroups,
                            importedDoc = gDoc,
                            fingerprintToNodeId = syncUpsert.fpToNodeId,
                            syncKeyToNodeId = syncUpsert.syncKeyToNodeId,
                            overwriteExistingByName = overwriteExistingConfig,
                        )
                        db.replaceAllGroups(merged.mergedGroups)
                        finalGroups = merged.mergedGroups
                        val mergeWord = if (overwriteExistingConfig) "覆盖同步" else "合并"
                        groupMsg = "，多选组 +${merged.importedCount}/$mergeWord ${merged.mergedCount}"
                    }

                    // Restore chain-proxy bindings & local clones metadata after both nodes and groups exist
                    pending.preview.nodeMetaBundle?.let { metaBundle ->
                        val allNodesNow = db.listNodes()
                        val chainRes = ShareBundleCodec.resolveImportedChainBindings(
                            allNodes = allNodesNow,
                            allGroups = finalGroups,
                            nodeMeta = metaBundle,
                            syncKeyToNodeId = syncUpsert.syncKeyToNodeId,
                            fpToNodeId = syncUpsert.fpToNodeId,
                            allowedSourceNodeIds = syncUpsert.nodeIdByIncomingIndex.values.toSet(),
                        )
                        if (chainRes.changedNodeIds.isNotEmpty()) {
                            val updatedById = chainRes.updatedNodes.associateBy { it.id }
                            for (cid in chainRes.changedNodeIds) {
                                updatedById[cid]?.let { db.upsertSingleNode(it) }
                            }
                        }
                        if (chainRes.appliedCount > 0) {
                            chainMsg = "，链式绑定 ${chainRes.appliedCount} 条"
                        }
                        for (w in chainRes.warnings) {
                            logStore.append("SYNC", "Chain import warning: $w")
                        }
                    }

                    pending.preview.groupsDoc?.let { gDoc ->
                        val allNodesAfterChain = db.listNodes()
                        val chainOnlyIds = ShareBundleCodec.identifyChainOnlyGroupIds(
                            groups = finalGroups,
                            nodes = allNodesAfterChain,
                            activeGroupId = if (workingSettings.routeMode == RouteMode.GROUP) {
                                workingSettings.activeGroupId
                            } else {
                                null
                            },
                        )
                        val businessGroups = finalGroups.filterNot { chainOnlyIds.contains(it.id) }
                        if ((wasEmptyInventory || overwriteExistingConfig) &&
                            gDoc.routeMode.equals("group", ignoreCase = true) &&
                            businessGroups.isNotEmpty()
                        ) {
                            val targetGroup = gDoc.activeGroupName
                                ?.trim()
                                ?.takeIf { it.isNotEmpty() }
                                ?.let { name -> businessGroups.firstOrNull { it.name.trim() == name } }
                                ?: businessGroups.first()
                            workingSettings = workingSettings.copy(
                                routeMode = RouteMode.GROUP,
                                activeGroupId = targetGroup.id,
                            )
                            db.saveSettings(workingSettings)
                            adoptedSettings = workingSettings
                        } else if (overwriteExistingConfig &&
                            gDoc.routeMode.equals("single", ignoreCase = true) &&
                            workingSettings.routeMode != RouteMode.SINGLE
                        ) {
                            val fallbackNode = allNodesAfterChain.firstOrNull {
                                it.id == workingSettings.activeSingleNodeId && it.enabled
                            } ?: allNodesAfterChain.firstOrNull { it.enabled }
                            if (fallbackNode != null) {
                                workingSettings = workingSettings.copy(
                                    routeMode = RouteMode.SINGLE,
                                    activeSingleNodeId = fallbackNode.id,
                                )
                                db.saveSettings(workingSettings)
                                adoptedSettings = workingSettings
                            }
                        }
                    }

                    if (alsoSaveToRelayBox && zipBytes != null && zipBytes.size <= AppDatabase.MAX_RELAY_BOX_ITEM_BYTES) {
                        db.saveRelayBoxEntry(
                            id = "box-${UUID.randomUUID().toString().replace("-", "").take(10)}",
                            name = pending.preview.manifest.name,
                            zipFp = pending.zipFpHex16,
                            payloadBytes = zipBytes,
                            nodeCount = pending.preview.nodes.size,
                            relayCount = pending.preview.relays.size,
                            groupCount = pending.preview.groupsDoc?.groups?.size ?: 0,
                        )
                    }
                    val actionPrefix = if (overwriteExistingConfig) "已覆盖同步" else "已导入"
                    Pair("$actionPrefix ${pending.preview.nodes.size} 节点、$relayCount 中转$groupMsg$chainMsg$prefsMsg", adoptedSettings)
                }
            }
            res.getOrNull()?.second?.let { adopted ->
                _state.update { it.copy(settings = adopted) }
            }
            reloadInventoryFromDb()
            res.fold(
                onSuccess = { (msg, _) ->
                    pendingZipBytesById.remove(pending.pendingId)
                    _state.update { it.copy(busy = false, pendingImportBundle = null, toastMessage = msg) }
                    if (_state.value.vpnStatus.running) {
                        cancelActiveSpeedTestInternal()
                        reloadOrStopAfterInventoryMutation(
                            stoppedToast = msg,
                            reloadedToast = "$msg（已热重载）",
                        )
                    }
                },
                onFailure = { err ->
                    if (err is CancellationException) {
                        _state.update { it.copy(busy = false) }
                        throw err
                    }
                    logStore.append("SYNC", SyncDiagnostics.formatSanitizedLogLine("confirm_import", err))
                    _state.update {
                        it.copy(
                            busy = false,
                            toastMessage = SyncDiagnostics.formatUserFacingMessage(err, "写入失败"),
                        )
                    }
                },
            )
        }
    }

    fun importFromContentUri(uri: Uri) {
        scope.launch {
            _state.update { it.copy(busy = true, pendingPushRelayBoxId = null) }
            val rawBytes = withContext(Dispatchers.IO) {
                runCatching {
                    appContext.contentResolver.openInputStream(uri)?.use { ins ->
                        val out = ByteArrayOutputStream()
                        val buf = ByteArray(8192)
                        var total = 0
                        while (true) {
                            val n = ins.read(buf)
                            if (n < 0) break
                            total += n
                            if (total > ShareBundleCodec.MAX_ZIP_FILE_BYTES) {
                                throw SecurityException("文件超过 17 MiB 安全上限")
                            }
                            out.write(buf, 0, n)
                        }
                        out.toByteArray()
                    } ?: throw IllegalArgumentException("无法读取所选文件")
                }
            }.getOrElse { err ->
                _state.update { it.copy(busy = false, toastMessage = "读取文件失败：${err.message}") }
                return@launch
            }

            // Detect CCSYNC01 encrypted envelope
            if (rawBytes.size >= 8 && rawBytes.copyOfRange(0, 8).contentEquals(SyncCrypto.MAGIC)) {
                val ccsyncId = storePendingCcsyncBytes(rawBytes)
                _state.update {
                    it.copy(
                        busy = false,
                        pendingCcsyncId = ccsyncId,
                        toastMessage = "已加载加密包 .ccsync，请扫描密钥二维码或输入口令解密",
                    )
                }
                return@launch
            }

            // Detect ZIP share bundle (PK\x03\x04)
            if (rawBytes.size >= 4 && rawBytes[0] == 0x50.toByte() && rawBytes[1] == 0x4b.toByte()) {
                val res = withContext(Dispatchers.IO) {
                    runCatching {
                        val preview = ShareBundleCodec.previewShareBundleZip(rawBytes)
                        val fp = SyncCrypto.bundleFingerprintHex16(rawBytes)
                        storePendingImportBundle(rawBytes, fp, preview, "本地 .zip 分享包")
                    }
                }
                res.fold(
                    onSuccess = { bundle ->
                        _state.update { it.copy(busy = false, pendingImportBundle = bundle) }
                    },
                    onFailure = { err ->
                        if (err is CancellationException) {
                            _state.update { it.copy(busy = false) }
                            throw err
                        }
                        logStore.append("SYNC", SyncDiagnostics.formatSanitizedLogLine("preview_zip", err))
                        _state.update {
                            it.copy(
                                busy = false,
                                toastMessage = SyncDiagnostics.formatUserFacingMessage(err, "分享包校验失败"),
                            )
                        }
                    },
                )
                return@launch
            }

            // Plain text YAML / URI list / subscription URL / mmrelay
            _state.update { it.copy(busy = false) }
            handleScannedOrPastedText(rawBytes.toString(Charsets.UTF_8), sourceLabel = "文件")
        }
    }

    fun decryptPendingCcsyncWithPassword(password: String) {
        val pendingId = _state.value.pendingCcsyncId ?: return
        val bytes = pendingCcsyncBytesById[pendingId] ?: return
        decryptPendingCcsync(bytes, fileKeyUri = null, password = password)
    }

    private fun decryptPendingCcsync(bytes: ByteArray, fileKeyUri: ParsedSyncUri?, password: String?) {
        scope.launch {
            _state.update { it.copy(busy = true) }
            try {
                val pulled = withContext(Dispatchers.IO) {
                    syncClient.decryptOfflineCcsyncFile(bytes, fileKeyUri = fileKeyUri, password = password)
                }
                pendingCcsyncBytesById.clear()
                val bundle = storePendingImportBundle(
                    zipBytes = pulled.zipBytes,
                    zipFpHex16 = pulled.zipFpHex16,
                    preview = pulled.preview,
                    sourceLabel = "离线 .ccsync 加密包",
                )
                _state.update {
                    it.copy(
                        busy = false,
                        pendingCcsyncId = null,
                        pendingImportBundle = bundle,
                    )
                }
            } catch (ce: CancellationException) {
                _state.update { it.copy(busy = false) }
                throw ce
            } catch (err: Throwable) {
                logStore.append("SYNC", SyncDiagnostics.formatSanitizedLogLine("decrypt_ccsync", err))
                _state.update {
                    it.copy(
                        busy = false,
                        toastMessage = SyncDiagnostics.formatUserFacingMessage(err, "解密失败"),
                    )
                }
            }
        }
    }

    fun deleteRelayBoxItem(id: String) {
        scope.launch {
            withContext(Dispatchers.IO) { db.deleteRelayBoxEntry(id) }
            reloadInventoryFromDb()
        }
    }

    fun clearRelayBox() {
        scope.launch {
            withContext(Dispatchers.IO) { db.clearRelayBox() }
            reloadInventoryFromDb()
            showToast("已清空随身接力箱")
        }
    }

    // ---- Speed Testing (scoped zero-disruption latency + relay latency + optional serial throughput) ----

    fun testAllLatencies() {
        val enabledIds = _state.value.nodes.filter { it.enabled }.map { it.id }
        testNodesLatency(enabledIds, scopeLabel = "测全部延迟")
    }

    /**
     * Scoped latency probe:
     * - Offline: bounded TCP connect RTT for the requested targets only.
     * - Running VPN: probes in-core targets directly with zero reload; for pruned targets, loads batches
     *   of `<= 32` proxy-only entries via isolated `runtime_probe_temp.yaml` (`extraProxyOnlyNodeIds` +
     *   `preferredSelectedByGroup` + locked `tunMtu`) without mutating active route groups or `runtime_config.yaml`,
     *   then deterministically restores compact config in `NonCancellable` finally.
     */
    fun testNodesLatency(
        targetNodeIds: List<String>,
        scopeLabel: String = "测延迟",
    ) {
        val curSnapshot = _state.value
        val nodeById = curSnapshot.nodes.associateBy { it.id }
        val targets = targetNodeIds
            .distinct()
            .mapNotNull { id -> nodeById[id]?.takeIf { it.enabled } }
        if (targets.isEmpty()) {
            showToast("当前范围内没有可测速的启用节点")
            return
        }

        val myRunId = speedTestRunSeq.incrementAndGet()
        speedTester.cancelActive()
        speedTestJob?.cancel()
        speedTestJob = scope.launch {
            val startGen = configGeneration.get()
            var status = vpnController.pollStatusIfRunning()
            syncCachedMixedFromStatus(status)
            _state.update {
                it.copy(
                    vpnStatus = status,
                    speedTestProgress = SpeedTestProgress(
                        running = true,
                        modeLabel = scopeLabel,
                        completed = 0,
                        total = targets.size,
                    ),
                )
            }

            val done = AtomicInteger(0)
            val reachable = AtomicInteger(0)
            var watchdogPaused = false
            var usedTempProbeConfig = false
            var restoreMixedPort = 0
            var restoreMixedSecret = ""
            var savedPreferredByGroup: Map<String, String> = emptyMap()

            fun recordResult(node: ProxyNodeRecord, ms: Int?) {
                val completed = done.incrementAndGet()
                if (ms != null) reachable.incrementAndGet()
                db.updateNodeMetrics(node.id, latencyMs = ms, clearLatency = (ms == null))
                _state.update { st ->
                    st.copy(
                        nodes = st.nodes.map { n ->
                            if (n.id == node.id) n.copy(lastLatencyMs = ms) else n
                        },
                        speedTestProgress = if (speedTestRunSeq.get() == myRunId) {
                            st.speedTestProgress.copy(
                                completed = completed,
                                currentNodeName = node.name,
                            )
                        } else {
                            st.speedTestProgress
                        },
                    )
                }
            }

            try {
                if (!status.running) {
                    speedTester.testLatencies(
                        nodes = targets,
                        restPort = 0,
                        restSecret = "",
                        onNodeDone = { nodeId, ms ->
                            val node = nodeById[nodeId] ?: return@testLatencies
                            recordResult(node, ms)
                        },
                    )
                    showToast("${scopeLabel}完成 (${reachable.get()}/${targets.size} 可达)")
                    return@launch
                }

                val (mixedPort, mixedSecret) = resolveLocalMixedCredentials(status, forceNew = false)
                restoreMixedPort = mixedPort
                restoreMixedSecret = mixedSecret
                val lockedTunMtu = status.tunMtu.coerceIn(1280, 9000)

                val baseCompiled = withContext(Dispatchers.IO) {
                    ConfigCompiler.compile(
                        settings = curSnapshot.settings,
                        nodes = curSnapshot.nodes,
                        groups = curSnapshot.groups,
                        relays = curSnapshot.relays,
                        localMixedPort = mixedPort,
                        localMixedSecret = mixedSecret,
                    )
                }

                val inCoreTargets = targets.filter { baseCompiled.compiledNodeNameById.containsKey(it.id) }
                val prunedTargets = targets.filterNot { baseCompiled.compiledNodeNameById.containsKey(it.id) }
                val unexpected404Ids = ConcurrentHashMap.newKeySet<String>()

                if (inCoreTargets.isNotEmpty()) {
                    speedTester.testLatencies(
                        nodes = inCoreTargets,
                        restPort = status.restPort,
                        restSecret = status.restSecret,
                        compiledNameById = baseCompiled.compiledNodeNameById,
                        onNodeNotInCore = { id -> unexpected404Ids.add(id) },
                        onNodeDone = { nodeId, ms ->
                            if (unexpected404Ids.contains(nodeId)) return@testLatencies
                            val node = nodeById[nodeId] ?: return@testLatencies
                            recordResult(node, ms)
                        },
                    )
                }

                val extraToProbe = buildList {
                    addAll(prunedTargets)
                    for (node in inCoreTargets) {
                        if (unexpected404Ids.contains(node.id)) add(node)
                    }
                }.distinctBy { it.id }

                if (extraToProbe.isNotEmpty()) {
                    savedPreferredByGroup = captureLiveGroupSelections(
                        status = status,
                        activeControllerGroup = status.controllerGroupName.ifBlank { baseCompiled.controllerGroupName },
                        preaccelEnabled = curSnapshot.settings.preaccelEnabled,
                    )
                    vpnController.setWatchdogPaused(true)
                    watchdogPaused = true

                    val batches = extraToProbe.chunked(TEMP_PROBE_BATCH_SIZE)
                    for (batch in batches) {
                        val batchIds = batch.map { it.id }.toSet()
                        val batchCompiled = vpnConfigMutex.withLock {
                            if (configGeneration.get() != startGen || speedTestRunSeq.get() != myRunId) {
                                throw CancellationException("配置或测速状态已变更，停止延迟测试")
                            }
                            val live = vpnController.pollStatusIfRunning()
                            if (!live.running) {
                                throw CancellationException("VPN 已断开，停止延迟测试")
                            }
                            status = live
                            withContext(Dispatchers.IO) {
                                val compiled = ConfigCompiler.compile(
                                    settings = _state.value.settings,
                                    nodes = _state.value.nodes,
                                    groups = _state.value.groups,
                                    relays = _state.value.relays,
                                    localMixedPort = mixedPort,
                                    localMixedSecret = mixedSecret,
                                    extraProxyOnlyNodeIds = batchIds,
                                    preferredSelectedByGroup = savedPreferredByGroup,
                                )
                                val tempFile = db.writeTempProbeConfigAtomically(compiled.yaml)
                                val reloadRes = vpnController.reloadVpn(
                                    configPath = tempFile.absolutePath,
                                    activeNodeName = compiled.activeGroupOrNodeName,
                                    activeNodeCount = compiled.activeNodeCount,
                                    controllerGroupName = compiled.controllerGroupName,
                                    tunMtu = lockedTunMtu,
                                    routeMode = _state.value.settings.routeMode.wireValue,
                                )
                                if (reloadRes != "OK") {
                                    throw IllegalStateException("临时入核测速准备失败：$reloadRes")
                                }
                                usedTempProbeConfig = true
                                compiled
                            }
                        }

                        val batch404 = ConcurrentHashMap.newKeySet<String>()
                        speedTester.testLatencies(
                            nodes = batch,
                            restPort = status.restPort,
                            restSecret = status.restSecret,
                            compiledNameById = batchCompiled.compiledNodeNameById,
                            onNodeNotInCore = { id -> batch404.add(id) },
                            onNodeDone = { nodeId, ms ->
                                val node = nodeById[nodeId] ?: return@testLatencies
                                if (batch404.contains(nodeId)) {
                                    val completed = done.incrementAndGet()
                                    _state.update { st ->
                                        st.copy(
                                            speedTestProgress = st.speedTestProgress.copy(
                                                completed = completed,
                                                currentNodeName = node.name,
                                            ),
                                        )
                                    }
                                } else {
                                    recordResult(node, ms)
                                }
                            },
                        )
                    }
                }

                showToast("${scopeLabel}完成 (${reachable.get()}/${targets.size} 可达)")
            } catch (err: Throwable) {
                if (err is CancellationException) {
                    throw err
                }
                logStore.append("SPEED", "Scoped latency test failed: ${err.message}")
                showToast("${scopeLabel}中断：${err.message ?: "请稍后重试"}")
            } finally {
                withContext(NonCancellable) {
                    if (usedTempProbeConfig) {
                        runCatching {
                            vpnConfigMutex.withLock {
                                val liveAfter = vpnController.pollStatusIfRunning()
                                val latest = _state.value
                                withContext(Dispatchers.IO) {
                                    if (configGeneration.get() == startGen &&
                                        liveAfter.running &&
                                        latest.nodes.any { it.enabled }
                                    ) {
                                        val compact = ConfigCompiler.compile(
                                            settings = latest.settings,
                                            nodes = latest.nodes,
                                            groups = latest.groups,
                                            relays = latest.relays,
                                            localMixedPort = restoreMixedPort,
                                            localMixedSecret = restoreMixedSecret,
                                            preferredSelectedByGroup = savedPreferredByGroup,
                                        )
                                        val cfgFile = db.writeRuntimeConfigAtomically(compact.yaml)
                                        vpnController.reloadVpn(
                                            configPath = cfgFile.absolutePath,
                                            activeNodeName = compact.activeGroupOrNodeName,
                                            activeNodeCount = compact.activeNodeCount,
                                            controllerGroupName = compact.controllerGroupName,
                                            tunMtu = liveAfter.tunMtu.coerceIn(1280, 9000),
                                            routeMode = latest.settings.routeMode.wireValue,
                                        )
                                    }
                                    db.clearTempProbeConfig()
                                }
                            }
                        }
                    } else {
                        withContext(Dispatchers.IO) { db.clearTempProbeConfig() }
                    }
                    if (speedTestRunSeq.get() == myRunId) {
                        if (watchdogPaused) {
                            runCatching { vpnController.setWatchdogPaused(false) }
                        }
                        _state.update { it.copy(speedTestProgress = SpeedTestProgress(running = false)) }
                    }
                }
            }
        }
    }

    private suspend fun captureLiveGroupSelections(
        status: VpnRuntimeStatus,
        activeControllerGroup: String,
        preaccelEnabled: Boolean,
    ): Map<String, String> {
        if (status.restPort !in 1..65535 || status.restSecret.isBlank()) return emptyMap()
        val preferred = LinkedHashMap<String, String>()
        if (activeControllerGroup.isNotBlank()) {
            speedTester.queryGroupCurrentSelection(
                restPort = status.restPort,
                restSecret = status.restSecret,
                groupName = activeControllerGroup,
            )?.let { now -> preferred[activeControllerGroup] = now }
        }
        if (preaccelEnabled) {
            speedTester.queryGroupCurrentSelection(
                restPort = status.restPort,
                restSecret = status.restSecret,
                groupName = ConfigCompiler.PREACCEL_SELECT_GROUP,
            )?.let { now -> preferred[ConfigCompiler.PREACCEL_SELECT_GROUP] = now }
        }
        return preferred
    }

    fun probeAllRelaysLatency() {
        val cur = _state.value
        if (cur.relays.isEmpty()) {
            showToast("当前没有可测速的国内提速中转")
            return
        }
        val myRunId = speedTestRunSeq.incrementAndGet()
        speedTester.cancelActive()
        speedTestJob?.cancel()
        speedTestJob = scope.launch {
            val targets = cur.relays.filter { it.enabled }.ifEmpty { cur.relays }
            _state.update {
                it.copy(
                    speedTestProgress = SpeedTestProgress(
                        running = true,
                        modeLabel = "测中转延迟",
                        completed = 0,
                        total = targets.size,
                    )
                )
            }
            val doneCount = AtomicInteger(0)
            val reachableCount = AtomicInteger(0)
            try {
                withContext(Dispatchers.IO) {
                    val sem = Semaphore(SpeedTester.MAX_PING_CONCURRENCY)
                    coroutineScope {
                        targets.map { relay ->
                            async {
                                sem.withPermit {
                                    val ms = speedTester.testRelayLatencyMs(
                                        relayName = relay.name,
                                        host = relay.server,
                                        port = relay.port,
                                        restPort = cur.vpnStatus.restPort,
                                        restSecret = cur.vpnStatus.restSecret,
                                        probeUrl = cur.settings.preaccelProbeUrl,
                                        timeoutMs = SpeedTester.PING_TIMEOUT_MS,
                                    )
                                    db.updateRelayLatency(relay.id, ms)
                                    if (ms != null) reachableCount.incrementAndGet()
                                    val completed = doneCount.incrementAndGet()
                                    _state.update { st ->
                                        st.copy(
                                            relays = st.relays.map { r ->
                                                if (r.id == relay.id) r.copy(lastProbeMs = ms) else r
                                            },
                                            speedTestProgress = if (speedTestRunSeq.get() == myRunId) {
                                                st.speedTestProgress.copy(
                                                    completed = completed,
                                                    currentNodeName = relay.name,
                                                )
                                            } else {
                                                st.speedTestProgress
                                            },
                                        )
                                    }
                                }
                            }
                        }.awaitAll()
                    }
                }
                showToast("国内提速延迟测试完成 (${reachableCount.get()}/${targets.size} 可达)")
            } finally {
                if (speedTestRunSeq.get() == myRunId) {
                    _state.update { it.copy(speedTestProgress = SpeedTestProgress(running = false)) }
                }
            }
        }
    }

    fun startSerialThroughputTest(selectedNodeIds: Set<String>, usePreAccel: Boolean) {
        val cur = _state.value
        val targets = cur.nodes.filter { selectedNodeIds.contains(it.id) }
        if (targets.isEmpty()) {
            showToast("请先勾选至少 1 个节点")
            return
        }
        val myRunId = speedTestRunSeq.incrementAndGet()
        speedTester.cancelActive()
        speedTestJob?.cancel()
        speedTestJob = scope.launch {
            var status = vpnController.pollStatusIfRunning()
            syncCachedMixedFromStatus(status)
            _state.update { it.copy(vpnStatus = status) }

            if (!status.running) {
                showToast("请先在首页开启连接后再测上下行")
                return@launch
            }
            if (cur.settings.routeMode == RouteMode.GROUP) {
                val activeGrp = cur.groups.firstOrNull { it.id == cur.settings.activeGroupId }
                if (activeGrp != null && activeGrp.mode.lowercase().startsWith("load_balance")) {
                    showToast("当前激活多选组为负载均衡模式，请先切至单节点或优选组后再测单节点上下行")
                    return@launch
                }
            }

            _state.update {
                it.copy(
                    speedTestProgress = SpeedTestProgress(
                        running = true,
                        modeLabel = if (usePreAccel) "串行上下行 (含443提速)" else "串行上下行 (直连对照)",
                        completed = 0,
                        total = targets.size,
                        usePreAccel = usePreAccel,
                    )
                )
            }

            var done = 0
            var tempExpandedForSpeedTest = false
            var watchdogPaused = false
            var restoreMixedPort = 0
            var restoreMixedSecret = ""
            var startGen = configGeneration.get()

            try {
                val prep = vpnConfigMutex.withLock {
                    if (speedTestRunSeq.get() != myRunId) {
                        throw CancellationException("测速已取消")
                    }
                    startGen = configGeneration.get()
                    val live = vpnController.pollStatusIfRunning()
                    if (!live.running) {
                        throw CancellationException("VPN 已断开，停止上下行测速")
                    }
                    status = live
                    val latest = _state.value
                    val (mixedPort, mixedSecret) = resolveLocalMixedCredentials(live, forceNew = false)
                    restoreMixedPort = mixedPort
                    restoreMixedSecret = mixedSecret

                    withContext(Dispatchers.IO) {
                        val normalCompiled = ConfigCompiler.compile(
                            settings = latest.settings,
                            nodes = latest.nodes,
                            groups = latest.groups,
                            relays = latest.relays,
                            localMixedPort = mixedPort,
                            localMixedSecret = mixedSecret,
                        )
                        val expandedCompiled = ConfigCompiler.compile(
                            settings = latest.settings,
                            nodes = latest.nodes,
                            groups = latest.groups,
                            relays = latest.relays,
                            extraIncludedNodeIds = selectedNodeIds,
                            localMixedPort = mixedPort,
                            localMixedSecret = mixedSecret,
                        )
                        val needsTempExpand = expandedCompiled.yaml != normalCompiled.yaml
                        val needsMixedReload = live.mixedPort <= 0 || live.mixedSecret.isBlank()
                        if (needsTempExpand || needsMixedReload) {
                            val tempFile = db.writeTempProbeConfigAtomically(expandedCompiled.yaml)
                            val reloadRes = vpnController.reloadVpn(
                                configPath = tempFile.absolutePath,
                                activeNodeName = expandedCompiled.activeGroupOrNodeName,
                                activeNodeCount = expandedCompiled.activeNodeCount,
                                controllerGroupName = expandedCompiled.controllerGroupName,
                                tunMtu = live.tunMtu.coerceIn(1280, 9000),
                                routeMode = latest.settings.routeMode.wireValue,
                            )
                            if (reloadRes != "OK") {
                                throw IllegalStateException("测速前准备配置失败：$reloadRes")
                            }
                            tempExpandedForSpeedTest = true
                            expandedCompiled
                        } else {
                            normalCompiled
                        }
                    }
                }

                if (tempExpandedForSpeedTest || status.mixedPort <= 0 || status.mixedSecret.isBlank()) {
                    status = vpnController.pollStatusIfRunning()
                    syncCachedMixedFromStatus(status)
                    _state.update { it.copy(vpnStatus = status) }
                }

                val effectiveGroupName = status.controllerGroupName.ifBlank { prep.controllerGroupName }
                val effectiveMixedPort = status.mixedPort.takeIf { it > 0 } ?: prep.localMixedPort
                val effectiveMixedSecret = status.mixedSecret.ifBlank { prep.localMixedSecret }
                restoreMixedPort = effectiveMixedPort
                restoreMixedSecret = effectiveMixedSecret

                val restoreNodeName = resolveRestoreNodeName(cur)
                val restorePreAccelTarget = resolveRestorePreAccelTarget(cur)

                vpnController.setWatchdogPaused(true)
                watchdogPaused = true
                logStore.append("SPEED", "Watchdog paused for serial throughput test (group=$effectiveGroupName, nodes=${targets.size})")

                speedTester.runSerialThroughputTest(
                    nodes = targets,
                    restPort = status.restPort,
                    restSecret = status.restSecret,
                    targetGroupName = effectiveGroupName,
                    usePreAccel = usePreAccel,
                    onPauseWatchdog = { paused ->
                        if (speedTestRunSeq.get() == myRunId) {
                            vpnController.setWatchdogPaused(paused)
                            watchdogPaused = paused
                            logStore.append("SPEED", if (paused) "Watchdog paused for throughput test" else "Watchdog resumed")
                        }
                    },
                    onProgress = { idx, total, node ->
                        if (speedTestRunSeq.get() == myRunId) {
                            _state.update {
                                it.copy(
                                    speedTestProgress = it.speedTestProgress.copy(
                                        completed = idx,
                                        total = total,
                                        currentNodeName = node.name,
                                    )
                                )
                            }
                        }
                    },
                    onNodeResult = { res ->
                        done++
                        // Never overwrite main latency metric with throughput probe timings
                        db.updateNodeMetrics(res.nodeId, latencyMs = null, downMbps = res.downMbps, upMbps = res.upMbps)
                        _state.update { st ->
                            st.copy(
                                nodes = st.nodes.map { n ->
                                    if (n.id == res.nodeId) {
                                        n.copy(
                                            lastDownMbps = res.downMbps ?: n.lastDownMbps,
                                            lastUpMbps = res.upMbps ?: n.lastUpMbps,
                                        )
                                    } else n
                                },
                                speedTestProgress = if (speedTestRunSeq.get() == myRunId) {
                                    st.speedTestProgress.copy(completed = done)
                                } else {
                                    st.speedTestProgress
                                },
                            )
                        }
                    },
                    mixedPort = effectiveMixedPort,
                    mixedSecret = effectiveMixedSecret,
                    restoreNodeName = restoreNodeName,
                    restorePreAccelTarget = restorePreAccelTarget,
                )
                showToast("上下行测速已完成 ($done/${targets.size})")
            } catch (err: Throwable) {
                if (err !is kotlinx.coroutines.CancellationException) {
                    logStore.append("SPEED", "Throughput test failed: ${err.message}")
                    showToast("上下行测速中断：${err.message}")
                } else {
                    throw err
                }
            } finally {
                withContext(NonCancellable) {
                    if (tempExpandedForSpeedTest) {
                        runCatching {
                            vpnConfigMutex.withLock {
                                val live = vpnController.pollStatusIfRunning()
                                val latest = _state.value
                                withContext(Dispatchers.IO) {
                                    if (configGeneration.get() == startGen &&
                                        live.running &&
                                        latest.nodes.any { it.enabled }
                                    ) {
                                        val compact = ConfigCompiler.compile(
                                            settings = latest.settings,
                                            nodes = latest.nodes,
                                            groups = latest.groups,
                                            relays = latest.relays,
                                            localMixedPort = restoreMixedPort,
                                            localMixedSecret = restoreMixedSecret,
                                        )
                                        val cfgFile = db.writeRuntimeConfigAtomically(compact.yaml)
                                        db.writeBootSnapshotAtomically(
                                            configPath = cfgFile.absolutePath,
                                            settings = latest.settings,
                                            activeNodeName = compact.activeGroupOrNodeName,
                                            activeNodeCount = compact.activeNodeCount,
                                            wasRunning = true,
                                            controllerGroupName = compact.controllerGroupName,
                                            tunMtu = live.tunMtu.coerceIn(1280, 9000),
                                            routeMode = latest.settings.routeMode.wireValue,
                                        )
                                        vpnController.reloadVpn(
                                            configPath = cfgFile.absolutePath,
                                            activeNodeName = compact.activeGroupOrNodeName,
                                            activeNodeCount = compact.activeNodeCount,
                                            controllerGroupName = compact.controllerGroupName,
                                            tunMtu = live.tunMtu.coerceIn(1280, 9000),
                                            routeMode = latest.settings.routeMode.wireValue,
                                        )
                                    }
                                    db.clearTempProbeConfig()
                                }
                            }
                        }
                    } else {
                        withContext(Dispatchers.IO) { db.clearTempProbeConfig() }
                    }
                    if (speedTestRunSeq.get() == myRunId) {
                        if (watchdogPaused) {
                            runCatching { vpnController.setWatchdogPaused(false) }
                        }
                        _state.update { it.copy(speedTestProgress = SpeedTestProgress(running = false)) }
                    }
                }
            }
        }
    }

    fun startSerialPurityTest(selectedNodeIds: Set<String>) {
        val cur = _state.value
        val targets = cur.nodes.filter { selectedNodeIds.contains(it.id) }
        if (targets.isEmpty()) {
            showToast("请先勾选至少 1 个节点")
            return
        }
        val myRunId = speedTestRunSeq.incrementAndGet()
        speedTester.cancelActive()
        speedTestJob?.cancel()
        speedTestJob = scope.launch {
            var status = vpnController.pollStatusIfRunning()
            syncCachedMixedFromStatus(status)
            _state.update { it.copy(vpnStatus = status) }

            if (!status.running) {
                showToast("请先在首页开启连接后再测解锁与纯净度")
                return@launch
            }
            if (cur.settings.routeMode == RouteMode.GROUP) {
                val activeGrp = cur.groups.firstOrNull { it.id == cur.settings.activeGroupId }
                if (activeGrp != null && activeGrp.mode.lowercase().startsWith("load_balance")) {
                    showToast("当前激活多选组为负载均衡模式，请先切至单节点或优选组后再测解锁与纯净度")
                    return@launch
                }
            }

            _state.update {
                it.copy(
                    speedTestProgress = SpeedTestProgress(
                        running = true,
                        modeLabel = "测 WSF/纯净度",
                        completed = 0,
                        total = targets.size,
                    )
                )
            }

            var done = 0
            var tempExpanded = false
            var watchdogPaused = false
            var restoreMixedPort = 0
            var restoreMixedSecret = ""
            var startGen = configGeneration.get()

            try {
                val prep = vpnConfigMutex.withLock {
                    if (speedTestRunSeq.get() != myRunId) {
                        throw CancellationException("探测已取消")
                    }
                    startGen = configGeneration.get()
                    val live = vpnController.pollStatusIfRunning()
                    if (!live.running) {
                        throw CancellationException("VPN 已断开，停止纯净度探测")
                    }
                    status = live
                    val latest = _state.value
                    val (mixedPort, mixedSecret) = resolveLocalMixedCredentials(live, forceNew = false)
                    restoreMixedPort = mixedPort
                    restoreMixedSecret = mixedSecret

                    withContext(Dispatchers.IO) {
                        val normalCompiled = ConfigCompiler.compile(
                            settings = latest.settings,
                            nodes = latest.nodes,
                            groups = latest.groups,
                            relays = latest.relays,
                            localMixedPort = mixedPort,
                            localMixedSecret = mixedSecret,
                        )
                        val expandedCompiled = ConfigCompiler.compile(
                            settings = latest.settings,
                            nodes = latest.nodes,
                            groups = latest.groups,
                            relays = latest.relays,
                            extraIncludedNodeIds = selectedNodeIds,
                            localMixedPort = mixedPort,
                            localMixedSecret = mixedSecret,
                        )
                        val needsTempExpand = expandedCompiled.yaml != normalCompiled.yaml
                        val needsMixedReload = live.mixedPort <= 0 || live.mixedSecret.isBlank()
                        if (needsTempExpand || needsMixedReload) {
                            val tempFile = db.writeTempProbeConfigAtomically(expandedCompiled.yaml)
                            val reloadRes = vpnController.reloadVpn(
                                configPath = tempFile.absolutePath,
                                activeNodeName = expandedCompiled.activeGroupOrNodeName,
                                activeNodeCount = expandedCompiled.activeNodeCount,
                                controllerGroupName = expandedCompiled.controllerGroupName,
                                tunMtu = live.tunMtu.coerceIn(1280, 9000),
                                routeMode = latest.settings.routeMode.wireValue,
                            )
                            if (reloadRes != "OK") {
                                throw IllegalStateException("探测前准备配置失败：$reloadRes")
                            }
                            tempExpanded = true
                            expandedCompiled
                        } else {
                            normalCompiled
                        }
                    }
                }

                if (tempExpanded || status.mixedPort <= 0 || status.mixedSecret.isBlank()) {
                    status = vpnController.pollStatusIfRunning()
                    syncCachedMixedFromStatus(status)
                    _state.update { it.copy(vpnStatus = status) }
                }

                val effectiveGroupName = status.controllerGroupName.ifBlank { prep.controllerGroupName }
                val effectiveMixedPort = status.mixedPort.takeIf { it > 0 } ?: prep.localMixedPort
                val effectiveMixedSecret = status.mixedSecret.ifBlank { prep.localMixedSecret }
                restoreMixedPort = effectiveMixedPort
                restoreMixedSecret = effectiveMixedSecret

                val restoreNodeName = resolveRestoreNodeName(cur)

                vpnController.setWatchdogPaused(true)
                watchdogPaused = true
                logStore.append("PURITY", "Watchdog paused for serial WSF/IP purity test (group=$effectiveGroupName, nodes=${targets.size})")

                speedTester.runSerialPurityTest(
                    nodes = targets,
                    restPort = status.restPort,
                    restSecret = status.restSecret,
                    targetGroupName = effectiveGroupName,
                    onPauseWatchdog = { paused ->
                        if (speedTestRunSeq.get() == myRunId) {
                            vpnController.setWatchdogPaused(paused)
                            watchdogPaused = paused
                        }
                    },
                    onProgress = { idx, total, node ->
                        if (speedTestRunSeq.get() == myRunId) {
                            _state.update {
                                it.copy(
                                    speedTestProgress = it.speedTestProgress.copy(
                                        completed = idx,
                                        total = total,
                                        currentNodeName = node.name,
                                    )
                                )
                            }
                        }
                    },
                    onNodeResult = { res ->
                        done++
                        // Strictly never touch `lastLatencyMs`
                        db.updateNodePurityMetrics(
                            nodeId = res.nodeId,
                            windsurfUnlocked = res.windsurfUnlocked,
                            ipClean = res.ipClean,
                            ipRiskLevel = res.ipRiskLevel,
                            ipAsn = res.ipAsn,
                        )
                        _state.update { st ->
                            st.copy(
                                nodes = st.nodes.map { n ->
                                    if (n.id == res.nodeId) {
                                        n.copy(
                                            windsurfUnlocked = res.windsurfUnlocked,
                                            ipClean = res.ipClean,
                                            ipRiskLevel = res.ipRiskLevel,
                                            ipAsn = res.ipAsn,
                                        )
                                    } else n
                                },
                                speedTestProgress = if (speedTestRunSeq.get() == myRunId) {
                                    st.speedTestProgress.copy(completed = done)
                                } else {
                                    st.speedTestProgress
                                },
                            )
                        }
                    },
                    mixedPort = effectiveMixedPort,
                    mixedSecret = effectiveMixedSecret,
                    restoreNodeName = restoreNodeName,
                )
                showToast("解锁与纯净度探测完成 ($done/${targets.size})")
            } catch (err: Throwable) {
                if (err !is kotlinx.coroutines.CancellationException) {
                    logStore.append("PURITY", "Purity test failed: ${err.message}")
                    showToast("探测中断：${err.message}")
                } else {
                    throw err
                }
            } finally {
                withContext(NonCancellable) {
                    if (tempExpanded) {
                        runCatching {
                            vpnConfigMutex.withLock {
                                val live = vpnController.pollStatusIfRunning()
                                val latest = _state.value
                                withContext(Dispatchers.IO) {
                                    if (configGeneration.get() == startGen &&
                                        live.running &&
                                        latest.nodes.any { it.enabled }
                                    ) {
                                        val compact = ConfigCompiler.compile(
                                            settings = latest.settings,
                                            nodes = latest.nodes,
                                            groups = latest.groups,
                                            relays = latest.relays,
                                            localMixedPort = restoreMixedPort,
                                            localMixedSecret = restoreMixedSecret,
                                        )
                                        val cfgFile = db.writeRuntimeConfigAtomically(compact.yaml)
                                        db.writeBootSnapshotAtomically(
                                            configPath = cfgFile.absolutePath,
                                            settings = latest.settings,
                                            activeNodeName = compact.activeGroupOrNodeName,
                                            activeNodeCount = compact.activeNodeCount,
                                            wasRunning = true,
                                            controllerGroupName = compact.controllerGroupName,
                                            tunMtu = live.tunMtu.coerceIn(1280, 9000),
                                            routeMode = latest.settings.routeMode.wireValue,
                                        )
                                        vpnController.reloadVpn(
                                            configPath = cfgFile.absolutePath,
                                            activeNodeName = compact.activeGroupOrNodeName,
                                            activeNodeCount = compact.activeNodeCount,
                                            controllerGroupName = compact.controllerGroupName,
                                            tunMtu = live.tunMtu.coerceIn(1280, 9000),
                                            routeMode = latest.settings.routeMode.wireValue,
                                        )
                                    }
                                    db.clearTempProbeConfig()
                                }
                            }
                        }
                    } else {
                        withContext(Dispatchers.IO) { db.clearTempProbeConfig() }
                    }
                    if (speedTestRunSeq.get() == myRunId) {
                        if (watchdogPaused) {
                            runCatching { vpnController.setWatchdogPaused(false) }
                        }
                        _state.update { it.copy(speedTestProgress = SpeedTestProgress(running = false)) }
                    }
                }
            }
        }
    }

    private fun resolveRestoreNodeName(cur: CatCloudUiState): String? {
        return if (cur.settings.routeMode == RouteMode.SINGLE) {
            cur.nodes.firstOrNull { it.id == cur.settings.activeSingleNodeId }?.name
                ?: cur.vpnStatus.activeNodeName.takeIf { it.isNotBlank() }
        } else {
            val activeGroup = cur.groups.firstOrNull { it.id == cur.settings.activeGroupId }
                ?: cur.groups.firstOrNull()
            activeGroup?.activeNodeId?.let { aid ->
                cur.nodes.firstOrNull { it.id == aid }?.name
            }
        }
    }

    private fun resolveRestorePreAccelTarget(cur: CatCloudUiState): String? {
        val enabledRelays = cur.relays.filter { it.enabled }
        if (!cur.settings.preaccelEnabled || enabledRelays.isEmpty()) return null
        val selection = NodeFingerprint.selectPhysicalHostRelays(enabledRelays)
        val activeRelay = enabledRelays.firstOrNull { it.id == cur.settings.preaccelActiveRelayId }
        val lbActive = selection.distinctHostCount >= 2 &&
            cur.settings.preaccelDispatchStrategy == PreAccelDispatchStrategy.LOAD_BALANCE
        if (lbActive || cur.settings.preaccelAutoFailover) {
            return ConfigCompiler.PREACCEL_FALLBACK_GROUP
        }
        val rawTarget = activeRelay?.name
            ?: enabledRelays.firstOrNull()?.name
        return rawTarget?.let { ConfigCompiler.sanitizeCompiledRelayProxyName(it) }
            ?.takeIf { it.isNotEmpty() }
            ?: ConfigCompiler.PREACCEL_FALLBACK_GROUP
    }

    fun stopSpeedTest() {
        speedTestRunSeq.incrementAndGet()
        speedTester.cancelActive()
        speedTestJob?.cancel()
        speedTestJob = null
        _state.update {
            it.copy(
                speedTestProgress = SpeedTestProgress(running = false),
                toastMessage = "已停止测速并保留已测结果",
            )
        }
    }

    // ---- Installed Apps & Sanitized Diagnostics ----

    fun loadInstalledAppsIfNeeded() {
        val cur = _state.value
        if (cur.installedApps.isNotEmpty() || cur.loadingInstalledApps) return
        scope.launch {
            _state.update { it.copy(loadingInstalledApps = true) }
            try {
                val apps = withContext(Dispatchers.IO) {
                    val pm = appContext.packageManager
                    val list = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        pm.getInstalledApplications(PackageManager.ApplicationInfoFlags.of(0))
                    } else {
                        @Suppress("DEPRECATION")
                        pm.getInstalledApplications(0)
                    }
                    list.filter { it.packageName != appContext.packageName }
                        .map { info ->
                            InstalledAppInfo(
                                packageName = info.packageName,
                                label = runCatching { pm.getApplicationLabel(info).toString() }
                                    .getOrDefault(info.packageName),
                                isSystemApp = (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0,
                            )
                        }
                        .sortedWith(compareBy<InstalledAppInfo> { it.isSystemApp }.thenBy { it.label.lowercase() })
                }
                _state.update { it.copy(installedApps = apps, loadingInstalledApps = false) }
            } catch (err: Throwable) {
                logStore.append("UI", "loadInstalledApps failed: ${err.message}")
                _state.update { it.copy(loadingInstalledApps = false) }
            }
        }
    }

    fun refreshLogs() {
        scope.launch {
            val lines = withContext(Dispatchers.IO) {
                LogRingStore.readMergedRecentLines(logDir, maxLines = 200)
            }
            _state.update { it.copy(recentLogs = lines) }
        }
    }

    private fun buildDiagnosticSummaryText(cur: CatCloudUiState): String {
        val sb = StringBuilder()
        sb.appendLine("=== CatCloud Android Diagnostics ===")
        sb.appendLine(
            "Version: ${BuildConfig.VERSION_NAME} (code ${BuildConfig.VERSION_CODE}) | " +
                "Core: Mihomo v1.19.34 | Device: ${Build.MANUFACTURER} ${Build.MODEL} | API: ${Build.VERSION.SDK_INT}"
        )
        sb.appendLine(
            "VPN: running=${cur.vpnStatus.running}, state=${cur.vpnStatus.state}, " +
                "uptime=${cur.vpnStatus.uptimeSec}s, watchdog=${cur.vpnStatus.watchdogStatus}, " +
                "routeMode=${cur.vpnStatus.routeMode}, mtu=${cur.vpnStatus.tunMtu}"
        )
        sb.appendLine(
            "Settings: proxyMode=${cur.settings.proxyMode.wireValue}, preaccel=${cur.settings.preaccelEnabled}, " +
                "perApp=${cur.settings.perAppMode.wireValue}(${cur.settings.perAppPackages.size}), " +
                "protectCatLinkDirect=${cur.settings.protectCatLinkDirect}, " +
                "bypassDomesticApps=${cur.settings.bypassDomesticApps}, " +
                "tunStack=${cur.settings.tunStack}, logLevel=${cur.settings.logLevel}"
        )
        sb.appendLine(
            "Inventory: nodes=${cur.nodes.size}, relays=${cur.relays.size}, " +
                "groups=${cur.groups.size}, activeNodes=${cur.vpnStatus.activeNodeCount}"
        )
        if (!cur.vpnStatus.lastError.isNullOrBlank()) {
            sb.appendLine("LastError: ${LogRingStore.sanitizeLine(cur.vpnStatus.lastError)}")
        }
        sb.appendLine("--- Crash Reports ---")
        val crashReports = runCatching { LogRingStore.readLastCrashReports(logDir).trim() }.getOrDefault("")
        if (crashReports.isNotEmpty()) {
            sb.appendLine(crashReports)
        } else {
            sb.appendLine("(none)")
        }
        sb.appendLine("--- Recent Logs (up to 200 merged lines) ---")
        val merged = LogRingStore.readMergedRecentLines(logDir, maxLines = 200)
        val lines = if (merged.isNotEmpty()) merged else logStore.readRecentLines(200)
        for (line in lines) {
            sb.appendLine(LogRingStore.sanitizeLine(line))
        }
        return sb.toString()
    }

    fun copyDiagnosticsToClipboard() {
        scope.launch {
            val cur = _state.value
            val summary = withContext(Dispatchers.IO) {
                buildDiagnosticSummaryText(cur)
            }
            val cm = appContext.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
            cm?.setPrimaryClip(ClipData.newPlainText("CatCloud Diagnostics", summary))
            showToast("已复制脱敏诊断摘要")
        }
    }

    fun exportDiagnosticReport(onExported: (File) -> Unit) {
        scope.launch {
            val cur = _state.value
            val res = withContext(Dispatchers.IO) {
                runCatching {
                    val diagDir = appContext.getExternalFilesDir("diag")
                        ?: throw IllegalStateException("外部存储诊断目录不可用")
                    val summary = buildDiagnosticSummaryText(cur)
                    val file = LogRingStore.exportDiagnosticReport(diagDir, summary)
                    val publicPath = DiagnosticExportHelper.mirrorToPublicDownloads(
                        context = appContext,
                        fileName = file.name,
                        content = summary,
                    )
                    logStore.append(
                        "DIAG",
                        "Exported diagnostic report: ${file.name} (${file.length()} bytes, public=${publicPath ?: "none"})",
                    )
                    Pair(file, publicPath)
                }
            }
            res.fold(
                onSuccess = { (file, publicPath) ->
                    val toast = if (!publicPath.isNullOrBlank()) {
                        "诊断包已同步保存至 $publicPath"
                    } else {
                        "诊断包已保存：${file.absolutePath}"
                    }
                    showToast(toast)
                    onExported(file)
                },
                onFailure = { err ->
                    logStore.append("DIAG", "Export diagnostic report failed: ${err.message}")
                    showToast("导出诊断包失败：${err.message ?: "未知错误"}")
                },
            )
        }
    }

    private suspend fun reloadInventoryFromDb() {
        val (nodes, relays, groups, boxItems) = withContext(Dispatchers.IO) {
            Tuple4(db.listNodes(), db.listRelays(), db.listGroups(), db.listRelayBoxItems())
        }
        val enabledRelays = relays.filter { it.enabled }
        var fixedSettings = ensureValidActiveRoute(_state.value.settings, nodes, groups)
        if (fixedSettings.preaccelActiveRelayId != null &&
            enabledRelays.none { it.id == fixedSettings.preaccelActiveRelayId }
        ) {
            fixedSettings = fixedSettings.copy(preaccelActiveRelayId = enabledRelays.firstOrNull()?.id)
        }
        if (fixedSettings.preaccelEnabled && enabledRelays.isEmpty()) {
            fixedSettings = fixedSettings.copy(preaccelEnabled = false, preaccelActiveRelayId = null)
        }
        if (fixedSettings != _state.value.settings) {
            withContext(Dispatchers.IO) { db.saveSettings(fixedSettings) }
        }
        _state.update {
            it.copy(
                nodes = nodes,
                relays = relays,
                groups = groups,
                settings = fixedSettings,
                relayBoxItems = boxItems,
            )
        }
    }

    private fun ensureValidActiveRoute(
        settings: AppSettings,
        nodes: List<ProxyNodeRecord>,
        groups: List<MultiGroupRecord>,
    ): AppSettings {
        val enabledNodes = nodes.filter { it.enabled }
        val smartDefaultId = NodeFingerprint.pickSmartDefaultNodeId(nodes) ?: enabledNodes.firstOrNull()?.id
        var next = settings
        if (next.routeMode == RouteMode.SINGLE) {
            val valid = next.activeSingleNodeId?.let { id -> enabledNodes.any { it.id == id } } == true
            if (!valid) {
                next = next.copy(activeSingleNodeId = smartDefaultId)
            }
        } else {
            val chainOnlyIds = ShareBundleCodec.identifyChainOnlyGroupIds(
                groups = groups,
                nodes = nodes,
                activeGroupId = null,
            )
            val businessGroups = groups.filterNot { chainOnlyIds.contains(it.id) }
            val valid = next.activeGroupId?.let { id ->
                businessGroups.any { it.id == id }
            } == true
            if (!valid) {
                val fallbackGroup = businessGroups.firstOrNull()
                next = if (fallbackGroup != null) {
                    next.copy(activeGroupId = fallbackGroup.id)
                } else {
                    next.copy(
                        routeMode = RouteMode.SINGLE,
                        activeGroupId = null,
                        activeSingleNodeId = next.activeSingleNodeId
                            ?.takeIf { sid -> enabledNodes.any { it.id == sid } }
                            ?: smartDefaultId,
                    )
                }
            }
        }
        return next
    }

    fun close() {
        speedTester.cancelActive()
        updateManager.cancelActiveDownload()
        updateCheckJob?.cancel()
        updateDownloadJob?.cancel()
        speedTestJob?.cancel()
        statusPollJob?.cancel()
        pendingZipBytesById.clear()
        pendingCcsyncBytesById.clear()
        vpnController.unbindSafely()
        scope.cancel()
        db.close()
    }

    private data class Tuple4<A, B, C, D>(val a: A, val b: B, val c: C, val d: D)
    private data class Tuple5<A, B, C, D, E>(val a: A, val b: B, val c: C, val d: D, val e: E)

    companion object {
        private const val TEMP_PROBE_BATCH_SIZE = 32
        private const val MAX_SUBSCRIPTION_BYTES = 16 * 1024 * 1024
        private const val SUBSCRIPTION_TIMEOUT_SEC = 15L
        private const val LOCAL_MIXED_AUTH_USER = "catcloud"
        private val PRIMARY_SUBSCRIPTION_UA = "CatCloud/${BuildConfig.VERSION_NAME} clash-verge/v2.2.3 mihomo"
        private const val FALLBACK_SUBSCRIPTION_UA = "clash-verge/v2.2.3"
        private val URL_PARAM_RE = Regex("(?i)(?:^|&)url=")

        private fun isSingleLineHttpUrl(text: String): Boolean {
            if (text.contains('\n') || text.contains('\r') || text.any { it.isWhitespace() }) return false
            if (!text.startsWith("http://", ignoreCase = true) && !text.startsWith("https://", ignoreCase = true)) {
                return false
            }
            val parsed = text.toHttpUrlOrNull() ?: return false
            return (parsed.scheme == "http" || parsed.scheme == "https") && parsed.host.isNotBlank()
        }

        /**
         * Extracts the subscription `url` query parameter from `clash://install-config?url=...`
         * or `catcloud://install-config?url=...`, supporting both percent-encoded URLs and
         * unencoded nested query strings (e.g. `clash://install-config?url=https://host/sub?a=1&b=2`).
         */
        fun extractInstallConfigSubscriptionUrl(raw: String): String? {
            val trimmed = raw.trim()
            val lower = trimmed.lowercase()
            val isInstallConfig = lower.startsWith("clash://install-config") ||
                lower.startsWith("catcloud://install-config")
            if (!isInstallConfig) return null

            val qIdx = trimmed.indexOf('?')
            if (qIdx < 0 || qIdx + 1 >= trimmed.length) return null
            val rawQuery = trimmed.substring(qIdx + 1)
            val match = URL_PARAM_RE.find(rawQuery) ?: return null
            val afterUrl = rawQuery.substring(match.range.last + 1).trim()
            if (afterUrl.isEmpty()) return null

            val candidate = when {
                afterUrl.startsWith("http://", ignoreCase = true) ||
                    afterUrl.startsWith("https://", ignoreCase = true) -> {
                    afterUrl
                }
                afterUrl.startsWith("http%3a", ignoreCase = true) ||
                    afterUrl.startsWith("https%3a", ignoreCase = true) -> {
                    val encodedSegment = afterUrl.substringBefore('&')
                    runCatching { URLDecoder.decode(encodedSegment, "UTF-8") }.getOrNull()?.trim().orEmpty()
                }
                else -> {
                    val encodedSegment = afterUrl.substringBefore('&')
                    runCatching { URLDecoder.decode(encodedSegment, "UTF-8") }.getOrNull()?.trim().orEmpty()
                }
            }
            val parsed = candidate.toHttpUrlOrNull() ?: return null
            return if ((parsed.scheme == "http" || parsed.scheme == "https") && parsed.host.isNotBlank()) {
                candidate
            } else {
                null
            }
        }
    }
}
