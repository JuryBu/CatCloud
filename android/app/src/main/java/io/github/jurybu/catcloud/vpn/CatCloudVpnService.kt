package io.github.jurybu.catcloud.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.IpPrefix
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Binder
import android.os.Build
import android.os.Debug
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import android.os.ParcelFileDescriptor
import android.os.Process
import android.os.SystemClock
import android.service.quicksettings.TileService
import androidx.annotation.RequiresApi
import androidx.core.content.ContextCompat
import io.github.jurybu.catcloud.MainActivity
import io.github.jurybu.catcloud.R
import io.github.jurybu.catcloud.core.MihomoBridge
import io.github.jurybu.catcloud.core.ProtectCallback
import io.github.jurybu.catcloud.data.AppDatabase
import io.github.jurybu.catcloud.data.LogRingStore
import io.github.jurybu.catcloud.data.NodeFingerprint
import io.github.jurybu.catcloud.engine.ConfigCompiler
import io.github.jurybu.catcloud.ipc.ICatCloudVpnControl
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileDescriptor
import java.io.PrintWriter
import java.net.Inet4Address
import java.net.InetAddress
import java.net.ServerSocket
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Isolated `:vpn` process foreground VPN service hosting the embedded Go Mihomo core.
 *
 * Strictly enforces Stage 18 Section 5.1 & 5.2 invariants:
 * - `onStartCommand` calls `startForeground` on line 1 (API 34+ `FOREGROUND_SERVICE_TYPE_SPECIAL_USE`, API 26–33 2-arg).
 * - `onBind` forwards `SERVICE_INTERFACE` to `super.onBind(intent)` first, then verifies `callingUid == myUid()`.
 * - Exact 2-step startup: collect physical DNS -> `nativeSetMemoryLimit` -> `nativePrepareConfig` ->
 *   `VpnService.Builder` (forced `addDisallowedApplication(packageName)`) -> `detachFd()` -> `nativeAttachTun`.
 * - Runs [DualOriginWatchdogRunner], `NetworkCallback`, `ScreenStateReceiver`, and `onTrimMemory`/`onLowMemory` GC.
 */
class CatCloudVpnService : VpnService() {

    private val serviceLock = Any()
    private val coreInitialized = AtomicBoolean(false)
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private lateinit var logStore: LogRingStore
    private lateinit var watchdogRunner: DualOriginWatchdogRunner

    @Volatile
    private var running = false
    @Volatile
    private var stateText = "stopped"
    @Volatile
    private var restPort = 0
    @Volatile
    private var restSecret = ""
    @Volatile
    private var activeNodeName = ""
    @Volatile
    private var controllerGroupName = ""
    @Volatile
    private var activeNodeCount = 0
    @Volatile
    private var mixedPort = 0
    @Volatile
    private var mixedSecret = ""
    @Volatile
    private var activeTunMtu = DEFAULT_TUN_MTU
    @Volatile
    private var activeTunStack = DEFAULT_TUN_STACK
    @Volatile
    private var protectCatLinkDirect = true
    @Volatile
    private var bypassDomesticAppsDirect = false
    @Volatile
    private var activeExcludeCidrs: List<String> = emptyList()
    @Volatile
    private var currentRouteMode = "single"
    @Volatile
    private var lastAllocatedRestPort = 0
    @Volatile
    private var startedAtMs = 0L
    @Volatile
    private var watchdogStatus = "idle"
    @Volatile
    private var lastError: String? = null

    private var lastConfigPath: String = ""
    private var lastPerAppMode: String = "bypass"
    private var lastPerAppPackages: Array<String> = emptyArray()

    private var networkCallbackRegistered = false
    private var screenReceiverRegistered = false

    private val networkMonitorLock = Any()
    private var netMonitorThread: HandlerThread? = null
    private var netMonitorHandler: Handler? = null
    private var pendingResetRunnable: Runnable? = null
    @Volatile
    private var vpnStartedElapsedMs: Long = 0L
    private var activePrimaryPhysicalHandle: Long? = null
    private var lastAppliedDnsCsv: String = ""
    private val trackedPhysicalNetworks = HashMap<Long, Network>()

    private val protectCallback = object : ProtectCallback {
        override fun protect(fd: Int): Boolean = this@CatCloudVpnService.protect(fd)
    }

    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            if (!running) return
            handlePhysicalNetworkEvent(network, linkProperties = null)
        }

        override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
            if (!running) return
            handlePhysicalNetworkEvent(network, linkProperties = null, capabilities = networkCapabilities)
        }

        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
            if (!running) return
            handlePhysicalNetworkEvent(network, linkProperties = linkProperties)
        }

        override fun onLost(network: Network) {
            if (!running) return
            handlePhysicalNetworkLost(network)
        }
    }

    private val screenStateReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            when (intent?.action) {
                Intent.ACTION_SCREEN_OFF -> {
                    watchdogRunner.engine.setScreenOff(true)
                    logStore.append("VPN", "Screen off -> watchdog interval stretched to 120s")
                }
                Intent.ACTION_SCREEN_ON -> {
                    watchdogRunner.engine.setScreenOff(false)
                    logStore.append("VPN", "Screen on -> watchdog interval restored to 25s")
                }
            }
        }
    }

    private val controlBinder = object : ICatCloudVpnControl.Stub() {
        override fun getStatusJson(): String {
            enforceSameUid()
            return buildStatusJson()
        }

        override fun startVpn(
            configPath: String?,
            perAppMode: String?,
            perAppPackages: Array<out String>?,
            activeNodeName: String?,
            controllerGroupName: String?,
            activeNodeCount: Int,
            tunMtu: Int,
            routeMode: String?,
        ): String {
            enforceSameUid()
            return startVpnInternal(
                configPath = configPath.orEmpty(),
                perAppMode = perAppMode ?: "bypass",
                perAppPackages = perAppPackages?.filterNotNull()?.toTypedArray() ?: emptyArray(),
                nodeName = activeNodeName.orEmpty(),
                groupName = controllerGroupName.orEmpty(),
                nodeCount = activeNodeCount,
                tunMtu = clampTunMtu(tunMtu),
                routeMode = routeMode?.trim()?.ifEmpty { "single" } ?: "single",
            )
        }

        override fun reloadVpn(
            configPath: String?,
            activeNodeName: String?,
            controllerGroupName: String?,
            activeNodeCount: Int,
            tunMtu: Int,
            routeMode: String?,
        ): String {
            enforceSameUid()
            return reloadVpnInternal(
                configPath = configPath.orEmpty(),
                nodeName = activeNodeName.orEmpty(),
                groupName = controllerGroupName.orEmpty(),
                nodeCount = activeNodeCount,
                tunMtu = clampTunMtu(tunMtu),
                routeMode = routeMode?.trim()?.ifEmpty { currentRouteMode } ?: currentRouteMode,
            )
        }

        override fun stopVpn() {
            enforceSameUid()
            stopVpnInternal(stopServiceAfter = true)
        }

        override fun forceRestartCore(): String {
            enforceSameUid()
            return forceRestartCoreInternal()
        }

        override fun forceGc() {
            enforceSameUid()
            if (MihomoBridge.isLoaded()) {
                MihomoBridge.nativeForceGc()
            }
        }

        override fun setWatchdogPaused(paused: Boolean) {
            enforceSameUid()
            watchdogRunner.setPaused(paused)
            logStore.append("VPN", if (paused) "Watchdog paused via IPC" else "Watchdog resumed via IPC")
        }
    }

    override fun onCreate() {
        super.onCreate()
        val logDir = File(filesDir, "logs")
        installProcessCrashHandler(logDir)
        logStore = LogRingStore(logDir, filePrefix = "catcloud-vpn")
        watchdogRunner = DualOriginWatchdogRunner(
            scope = serviceScope,
            onStatusUpdate = { status ->
                watchdogStatus = status
            },
            onActiveNodeSwitched = { newNode ->
                activeNodeName = newNode
                if (running) {
                    updateNotification(getString(R.string.vpn_notification_title_running), newNode)
                }
            },
            onLog = { tag, message ->
                logStore.append(tag, message)
            },
        )
        ensureNotificationChannel()
    }

    override fun dump(fd: FileDescriptor?, writer: PrintWriter?, args: Array<out String>?) {
        val out = writer ?: return
        val logDir = File(filesDir, "logs")
        val versionName = runCatching {
            val pi = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                packageManager.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(0))
            } else {
                @Suppress("DEPRECATION")
                packageManager.getPackageInfo(packageName, 0)
            }
            pi.versionName ?: "unknown"
        }.getOrDefault("unknown")
        val uptimeSec = if (running && startedAtMs > 0L) {
            ((System.currentTimeMillis() - startedAtMs) / 1000L).coerceAtLeast(0L)
        } else {
            0L
        }
        val rt = Runtime.getRuntime()
        val heapUsedMiB = (rt.totalMemory() - rt.freeMemory()) / (1024L * 1024L)
        val heapMaxMiB = rt.maxMemory() / (1024L * 1024L)
        val totalPssKiB = runCatching {
            val mi = Debug.MemoryInfo()
            Debug.getMemoryInfo(mi)
            mi.totalPss
        }.getOrDefault(-1)

        val report = formatSanitizedDumpReport(
            version = versionName,
            running = running,
            state = stateText,
            uptimeSec = uptimeSec,
            tunMtu = activeTunMtu,
            tunStack = activeTunStack,
            routeMode = currentRouteMode,
            perAppMode = lastPerAppMode,
            perAppPackagesCount = lastPerAppPackages.size,
            protectCatLinkDirect = protectCatLinkDirect,
            bypassDomesticAppsDirect = bypassDomesticAppsDirect,
            activeNodeName = activeNodeName,
            controllerGroupName = controllerGroupName,
            activeNodeCount = activeNodeCount,
            watchdogStatus = watchdogStatus,
            lastError = lastError,
            heapUsedMiB = heapUsedMiB,
            heapMaxMiB = heapMaxMiB,
            totalPssKiB = totalPssKiB,
            crashReports = LogRingStore.readLastCrashReports(logDir),
            recentLogs = LogRingStore.readMergedRecentLines(logDir, 200),
        )
        out.print(report)
        out.flush()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // Iron rule: call startForeground on line 1 to prevent Android 5s FGS ANR crash.
        startForegroundCompat(buildNotification(getString(R.string.vpn_notification_title_starting), ""))

        when (intent?.action) {
            ACTION_STOP -> {
                serviceScope.launch(Dispatchers.IO) {
                    stopVpnInternal(stopServiceAfter = true)
                }
                return START_NOT_STICKY
            }
            ACTION_START_FROM_SNAPSHOT -> {
                serviceScope.launch(Dispatchers.IO) {
                    val res = startFromBootSnapshot()
                    if (!res.startsWith("OK")) {
                        logStore.append("VPN", "Snapshot start failed: $res")
                        stopVpnInternal(stopServiceAfter = true)
                    }
                }
                return START_STICKY
            }
        }
        return START_STICKY
    }

    override fun onBind(intent: Intent?): IBinder? {
        // Iron rule: preserve Android system VpnService binding & onRevoke() delivery!
        if (intent?.action == SERVICE_INTERFACE) {
            return super.onBind(intent)
        }
        if (Binder.getCallingUid() != Process.myUid()) {
            return null
        }
        return controlBinder
    }

    override fun onTrimMemory(level: Int) {
        super.onTrimMemory(level)
        if (MihomoBridge.isLoaded()) {
            MihomoBridge.nativeForceGc()
        }
    }

    override fun onLowMemory() {
        super.onLowMemory()
        if (MihomoBridge.isLoaded()) {
            MihomoBridge.nativeForceGc()
        }
    }

    override fun onRevoke() {
        logStore.append("VPN", "VPN permission revoked by OS")
        stopVpnInternal(stopServiceAfter = true)
        super.onRevoke()
    }

    override fun onDestroy() {
        stopVpnInternal(stopServiceAfter = false)
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun startVpnInternal(
        configPath: String,
        perAppMode: String,
        perAppPackages: Array<String>,
        nodeName: String,
        groupName: String,
        nodeCount: Int,
        tunMtu: Int = DEFAULT_TUN_MTU,
        routeMode: String = "single",
    ): String = synchronized(serviceLock) {
        startForegroundCompat(buildNotification(getString(R.string.vpn_notification_title_starting), nodeName))
        stateText = "starting"
        lastError = null
        val effectiveMtu = clampTunMtu(tunMtu)
        val effectiveRouteMode = routeMode.trim().ifEmpty { "single" }

        val cfgFile = resolveSafeConfigFile(configPath)
            ?: return failAndReturn("ERR:INVALID_CONFIG_PATH")
        val yamlText = runCatching { cfgFile.readText(Charsets.UTF_8) }.getOrElse {
            return failAndReturn("ERR:READ_CONFIG_FAILED:${it.message}")
        }
        val (parsedMixedPort, parsedMixedSecret) = extractLoopbackMixedConfig(yamlText)
        val headerMeta = extractYamlHeaderMeta(yamlText)
        val effectiveTunStack = headerMeta.tunStack
        val effectiveProtectCatLink = headerMeta.protectCatLink
        val effectiveBypassDomesticApps = headerMeta.bypassDomesticApps
        val effectiveExcludeCidrs = headerMeta.excludeCidrs

        if (!MihomoBridge.ensureLoaded()) {
            return failAndReturn("ERR:NATIVE_LIB_MISSING:${MihomoBridge.lastLoadError()}")
        }

        val homeDir = File(filesDir, "mihomo").apply { mkdirs() }
        if (coreInitialized.compareAndSet(false, true)) {
            val initErr = MihomoBridge.nativeInit(homeDir.absolutePath, protectCallback)
            if (initErr.isNotBlank()) {
                coreInitialized.set(false)
                return failAndReturn("ERR:NATIVE_INIT:$initErr")
            }
        }

        // Step 0: Collect physical NIC DNS and push to Go core
        val dnsCsv = collectActivePhysicalDnsCsv()
        MihomoBridge.nativeUpdateSystemDns(dnsCsv)

        // Step 1: Set dynamic GOMEMLIMIT tier (<=40 -> 24MiB, 41..199 -> 32MiB, >=200 -> 48MiB)
        // and configure requested sing-tun stack (`gvisor` | `mixed` | `system`)
        val memLimit = MihomoBridge.computeMemoryLimitBytes(nodeCount)
        MihomoBridge.nativeSetMemoryLimit(memLimit, 25)
        runCatching { MihomoBridge.nativeSetTunStack(effectiveTunStack) }

        // Step 2: Allocate loopback controller port + 32-byte random Bearer Secret, prepare Go config
        val port = allocateLoopbackPort()
        val secret = generateRandomHexSecret(32)
        val prepErr = MihomoBridge.nativePrepareConfig(yamlText, "127.0.0.1:$port", secret)
        if (prepErr.isNotBlank()) {
            return failAndReturn("ERR:PREPARE_CONFIG:$prepErr")
        }

        // Step 3: Build Android TUN interface (forced self-exclusion + CatLink lifeline + domestic app direct bypass + IPv6 + private/relay route exclusions + dynamic MTU)
        val pfd = establishTunInterface(
            perAppMode = perAppMode,
            perAppPackages = perAppPackages,
            tunMtu = effectiveMtu,
            protectCatLink = effectiveProtectCatLink,
            bypassDomesticApps = effectiveBypassDomesticApps,
            dynamicExcludeCidrs = effectiveExcludeCidrs,
        )
        if (pfd == null) {
            runCatching { MihomoBridge.nativeStopTun() }
            return failAndReturn("ERR:VPN_ESTABLISH_FAILED", stopService = true)
        }

        // Transfer FD ownership to Go sing_tun (NEVER call pfd.close() after detachFd -> prevents fdsan SIGABRT)
        val tunFd = pfd.detachFd()

        // Step 4: Attach TUN FD to Go core (ownership transferred to Go tun.go / sing_tun;
        // never close tunFd again on Kotlin side to prevent double-close / fdsan SIGABRT).
        var appliedTunStack = effectiveTunStack
        var attachErr = MihomoBridge.nativeAttachTun(tunFd, effectiveMtu)
        if (attachErr.isNotBlank() && effectiveTunStack != DEFAULT_TUN_STACK) {
            logStore.append(
                "VPN",
                "TUN stack '$effectiveTunStack' attach failed ($attachErr); auto-falling back to '$DEFAULT_TUN_STACK'",
            )
            // Note: failed sing_tun.New already closed tunFd and left activeTun=nil;
            // do NOT call nativeStopTun() here because it also stops the prepared REST controller.
            runCatching { MihomoBridge.nativeSetTunStack(DEFAULT_TUN_STACK) }
            val retryPfd = establishTunInterface(
                perAppMode = perAppMode,
                perAppPackages = perAppPackages,
                tunMtu = effectiveMtu,
                protectCatLink = effectiveProtectCatLink,
                bypassDomesticApps = effectiveBypassDomesticApps,
                dynamicExcludeCidrs = effectiveExcludeCidrs,
            )
            if (retryPfd != null) {
                val retryFd = retryPfd.detachFd()
                attachErr = MihomoBridge.nativeAttachTun(retryFd, effectiveMtu)
                if (attachErr.isBlank()) {
                    appliedTunStack = DEFAULT_TUN_STACK
                }
            }
        }
        if (attachErr.isNotBlank()) {
            runCatching { MihomoBridge.nativeStopTun() }
            return failAndReturn("ERR:ATTACH_TUN:$attachErr", stopService = true)
        }

        val resolvedGroupName = groupName.trim().ifEmpty { nodeName.trim() }
        lastConfigPath = cfgFile.absolutePath
        lastPerAppMode = perAppMode
        lastPerAppPackages = perAppPackages.copyOf()
        restPort = port
        restSecret = secret
        activeNodeName = nodeName
        controllerGroupName = resolvedGroupName
        activeNodeCount = nodeCount
        mixedPort = parsedMixedPort
        mixedSecret = parsedMixedSecret
        activeTunMtu = effectiveMtu
        activeTunStack = appliedTunStack
        protectCatLinkDirect = effectiveProtectCatLink
        bypassDomesticAppsDirect = effectiveBypassDomesticApps
        activeExcludeCidrs = effectiveExcludeCidrs
        currentRouteMode = effectiveRouteMode
        startedAtMs = System.currentTimeMillis()
        running = true
        stateText = "running"

        registerRuntimeObservers(initialDnsCsv = dnsCsv)
        watchdogRunner.updatePreaccelConfig(
            enabled = headerMeta.preaccelEnabled,
            autoFailover = headerMeta.preaccelAutoFailover,
            manualPinned = headerMeta.preaccelManualPinned,
        )
        watchdogRunner.updateChainTopology(
            chainGroups = headerMeta.chainGroups,
            fallbackPoolMap = headerMeta.fallbackPoolMap,
        )
        watchdogRunner.start(
            restPort = port,
            restSecret = secret,
            groupNameProvider = { controllerGroupName.ifBlank { activeNodeName } },
            routeModeProvider = { currentRouteMode },
        )
        updateNotification(getString(R.string.vpn_notification_title_running), nodeName)
        requestTileRefresh()
        logStore.append(
            "VPN",
            "Tunnel started (nodes=$nodeCount, memLimitMiB=${memLimit / (1024 * 1024)}, perApp=$perAppMode, protectCatLink=$effectiveProtectCatLink, bypassDomesticApps=$effectiveBypassDomesticApps, excludeCidrs=${effectiveExcludeCidrs.size}, group=$resolvedGroupName, mtu=$effectiveMtu, tunStack=$appliedTunStack, routeMode=$effectiveRouteMode)",
        )
        "OK"
    }

    private fun reloadVpnInternal(
        configPath: String,
        nodeName: String,
        groupName: String,
        nodeCount: Int,
        tunMtu: Int = activeTunMtu,
        routeMode: String = currentRouteMode,
    ): String = synchronized(serviceLock) {
        val effectiveMtu = clampTunMtu(tunMtu)
        val effectiveRouteMode = routeMode.trim().ifEmpty { currentRouteMode }
        if (!running) {
            return startVpnInternal(
                configPath = configPath,
                perAppMode = lastPerAppMode,
                perAppPackages = lastPerAppPackages,
                nodeName = nodeName,
                groupName = groupName,
                nodeCount = nodeCount,
                tunMtu = effectiveMtu,
                routeMode = effectiveRouteMode,
            )
        }
        val cfgFile = resolveSafeConfigFile(configPath) ?: run {
            lastError = "ERR:INVALID_CONFIG_PATH"
            logStore.append("VPN", "Reload rejected: ERR:INVALID_CONFIG_PATH")
            return "ERR:INVALID_CONFIG_PATH"
        }
        val yamlText = runCatching { cfgFile.readText(Charsets.UTF_8) }.getOrElse {
            val err = "ERR:READ_CONFIG_FAILED:${it.message}"
            lastError = err
            logStore.append("VPN", "Reload failed: $err")
            return err
        }
        val (parsedMixedPort, parsedMixedSecret) = extractLoopbackMixedConfig(yamlText)
        val headerMeta = extractYamlHeaderMeta(yamlText)
        val effectiveTunStack = headerMeta.tunStack
        val effectiveProtectCatLink = headerMeta.protectCatLink
        val effectiveBypassDomesticApps = headerMeta.bypassDomesticApps
        val effectiveExcludeCidrs = headerMeta.excludeCidrs
        val memLimit = MihomoBridge.computeMemoryLimitBytes(nodeCount)
        MihomoBridge.nativeSetMemoryLimit(memLimit, 25)
        runCatching { MihomoBridge.nativeSetTunStack(effectiveTunStack) }
        val reloadErr = MihomoBridge.nativeReloadConfig(yamlText)
        if (reloadErr.isNotBlank()) {
            lastError = reloadErr
            logStore.append("VPN", "Reload error: $reloadErr")
            return "ERR:RELOAD:$reloadErr"
        }

        currentRouteMode = effectiveRouteMode
        watchdogRunner.updatePreaccelConfig(
            enabled = headerMeta.preaccelEnabled,
            autoFailover = headerMeta.preaccelAutoFailover,
            manualPinned = headerMeta.preaccelManualPinned,
        )
        watchdogRunner.updateChainTopology(
            chainGroups = headerMeta.chainGroups,
            fallbackPoolMap = headerMeta.fallbackPoolMap,
        )

        // Seamlessly rebuild TUN FD when effective MTU, TUN stack, CatLink lifeline, domestic app bypass, or dynamic exclude CIDRs change
        val needsTunRebuild = effectiveMtu != activeTunMtu ||
            effectiveTunStack != activeTunStack ||
            effectiveProtectCatLink != protectCatLinkDirect ||
            effectiveBypassDomesticApps != bypassDomesticAppsDirect ||
            effectiveExcludeCidrs != activeExcludeCidrs
        if (needsTunRebuild) {
            val newPfd = establishTunInterface(
                perAppMode = lastPerAppMode,
                perAppPackages = lastPerAppPackages,
                tunMtu = effectiveMtu,
                protectCatLink = effectiveProtectCatLink,
                bypassDomesticApps = effectiveBypassDomesticApps,
                dynamicExcludeCidrs = effectiveExcludeCidrs,
            )
            if (newPfd == null) {
                runCatching { MihomoBridge.nativeSetTunStack(activeTunStack) }
                val err = "ERR:TUN_REBUILD_FAILED"
                lastError = err
                logStore.append("VPN", "TUN rebuild (mtu=$effectiveMtu, stack=$effectiveTunStack, protectCatLink=$effectiveProtectCatLink, bypassDomesticApps=$effectiveBypassDomesticApps, excludeCidrs=${effectiveExcludeCidrs.size}) failed: establishTunInterface returned null; kept active TUN")
                return err
            } else {
                // Transfer FD ownership to Go sing_tun (NEVER call newPfd.close() after detachFd)
                val newFd = newPfd.detachFd()
                val attachErr = MihomoBridge.nativeAttachTun(newFd, effectiveMtu)
                if (attachErr.isNotBlank()) {
                    runCatching { MihomoBridge.nativeStopTun() }
                    return failAndReturn("ERR:REATTACH_TUN:$attachErr", stopService = true)
                }
                activeTunMtu = effectiveMtu
                activeTunStack = effectiveTunStack
                protectCatLinkDirect = effectiveProtectCatLink
                bypassDomesticAppsDirect = effectiveBypassDomesticApps
                activeExcludeCidrs = effectiveExcludeCidrs
                MihomoBridge.nativeResetNetwork()
                logStore.append("VPN", "Rebuilt TUN interface (mtu=$effectiveMtu, tunStack=$effectiveTunStack, protectCatLink=$effectiveProtectCatLink, bypassDomesticApps=$effectiveBypassDomesticApps, excludeCidrs=${effectiveExcludeCidrs.size})")
            }
        }

        val resolvedGroupName = groupName.trim().ifEmpty { nodeName.trim() }
        lastConfigPath = cfgFile.absolutePath
        activeNodeName = nodeName
        controllerGroupName = resolvedGroupName
        activeNodeCount = nodeCount
        mixedPort = parsedMixedPort
        mixedSecret = parsedMixedSecret
        lastError = null
        updateNotification(getString(R.string.vpn_notification_title_running), nodeName)
        logStore.append("VPN", "Hot-reloaded config (nodes=$nodeCount, group=$resolvedGroupName, mixedPort=$parsedMixedPort, mtu=$activeTunMtu, tunStack=$activeTunStack, routeMode=$currentRouteMode)")
        "OK"
    }

    private fun forceRestartCoreInternal(): String = synchronized(serviceLock) {
        val prevConfig = lastConfigPath
        val prevMode = lastPerAppMode
        val prevPkgs = lastPerAppPackages.copyOf()
        val prevNode = activeNodeName
        val prevGroup = controllerGroupName
        val prevCount = activeNodeCount
        val prevMtu = activeTunMtu
        val prevRouteMode = currentRouteMode

        stopVpnInternal(stopServiceAfter = false)
        val snapRes = startFromBootSnapshot()
        if (snapRes.startsWith("OK") || prevConfig.isBlank()) {
            return snapRes
        }
        return startVpnInternal(
            configPath = prevConfig,
            perAppMode = prevMode,
            perAppPackages = prevPkgs,
            nodeName = prevNode,
            groupName = prevGroup,
            nodeCount = prevCount,
            tunMtu = prevMtu,
            routeMode = prevRouteMode,
        )
    }

    private fun stopVpnInternal(stopServiceAfter: Boolean) = synchronized(serviceLock) {
        val wasRunning = running
        running = false
        watchdogRunner.stop()
        unregisterRuntimeObservers()
        if (MihomoBridge.isLoaded() && (wasRunning || coreInitialized.get())) {
            runCatching { MihomoBridge.nativeStopTun() }
            runCatching { MihomoBridge.nativeForceGc() }
        }
        stateText = "stopped"
        restPort = 0
        restSecret = ""
        controllerGroupName = ""
        mixedPort = 0
        mixedSecret = ""
        bypassDomesticAppsDirect = false
        activeExcludeCidrs = emptyList()
        startedAtMs = 0L
        watchdogStatus = "idle"
        requestTileRefresh()
        if (stopServiceAfter) {
            stopForegroundCompat()
            stopSelf()
        }
    }

    private fun startFromBootSnapshot(): String {
        val snapFile = File(filesDir, AppDatabase.BOOT_SNAPSHOT_FILENAME)
        if (!snapFile.isFile) return "ERR:NO_SNAPSHOT"
        val obj = runCatching { JSONObject(snapFile.readText(Charsets.UTF_8)) }.getOrNull()
            ?: return "ERR:CORRUPT_SNAPSHOT"
        val cfgPath = obj.optString("config_path", "")
        val mode = obj.optString("per_app_mode", "bypass")
        val pkgsArr = obj.optJSONArray("per_app_packages")
        val pkgs = ArrayList<String>()
        if (pkgsArr != null) {
            for (i in 0 until pkgsArr.length()) {
                val p = pkgsArr.optString(i, "").trim()
                if (p.isNotEmpty()) pkgs.add(p)
            }
        }
        val nodeName = obj.optString("active_node_name", "")
        val groupName = obj.optString("controller_group_name", "").ifBlank { nodeName }
        val nodeCount = obj.optInt("active_node_count", 1)
        val tunMtu = clampTunMtu(obj.optInt("tun_mtu", DEFAULT_TUN_MTU))
        val routeMode = obj.optString("route_mode", "single").trim().ifEmpty { "single" }
        return startVpnInternal(cfgPath, mode, pkgs.toTypedArray(), nodeName, groupName, nodeCount, tunMtu, routeMode)
    }

    private fun configureBaseTunBuilder(
        builder: VpnService.Builder,
        effectiveMtu: Int,
        dynamicExcludeCidrs: List<String> = emptyList(),
    ): VpnService.Builder {
        builder
            .setSession("CatCloud")
            .addAddress(TUN_ADDR_V4, TUN_PREFIX_V4)
            .addRoute("0.0.0.0", 0)
            .addDnsServer(TUN_DNS_V4)
            .setMtu(effectiveMtu)

        // Capture IPv6 traffic into TUN to prevent dual-stack 5G / campus IPv6 leakage
        runCatching {
            builder
                .addAddress(TUN_ADDR_V6, TUN_PREFIX_V6)
                .addRoute("::", 0)
                .addDnsServer(TUN_DNS_V6)
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            runCatching { builder.setMetered(false) }
        }

        // API 33+: exclude private/LAN/link-local/multicast routes plus validated public pre-accel
        // relay host routes (`/32` or `/128`, <= 16) in ALL/BYPASS/ALLOW modes via an isolated helper.
        // NEVER exclude 172.16.0.0/12 (preserves TUN 172.19.0.1/30 & DNS 172.19.0.2) or fc00::/7.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            Api33TunHelper.applyExcludeRoutes(builder, EXCLUDED_PRIVATE_CIDRS, dynamicExcludeCidrs)
        }
        return builder
    }

    private fun establishTunInterface(
        perAppMode: String,
        perAppPackages: Array<String>,
        tunMtu: Int,
        protectCatLink: Boolean = this.protectCatLinkDirect,
        bypassDomesticApps: Boolean = this.bypassDomesticAppsDirect,
        dynamicExcludeCidrs: List<String> = this.activeExcludeCidrs,
    ): ParcelFileDescriptor? {
        val effectiveMtu = clampTunMtu(tunMtu)
        val builder = configureBaseTunBuilder(Builder(), effectiveMtu, dynamicExcludeCidrs)
        val disallowedAdded = HashSet<String>()

        // Iron rule: unconditionally exclude self packageName to prevent VPN routing loop.
        disallowedAdded.add(packageName)
        runCatching { builder.addDisallowedApplication(packageName) }

        // Default VPN lifeline: keep CatLink direct in bypass & global modes unless YAML explicitly opts out.
        if (protectCatLink && !perAppMode.equals("allow", ignoreCase = true)) {
            if (disallowedAdded.add(CATLINK_PACKAGE_NAME)) {
                runCatching { builder.addDisallowedApplication(CATLINK_PACKAGE_NAME) }
            }
        }

        // Physical direct bypass for pure domestic mainstream apps in RULE mode (zero TUN/gVisor overhead).
        if (bypassDomesticApps && !perAppMode.equals("allow", ignoreCase = true)) {
            for (pkg in DOMESTIC_DIRECT_APP_PACKAGES) {
                if (disallowedAdded.add(pkg)) {
                    runCatching { builder.addDisallowedApplication(pkg) }
                }
            }
        }

        when (perAppMode.lowercase()) {
            "bypass" -> {
                for (pkg in perAppPackages) {
                    val clean = pkg.trim()
                    if (clean.isNotEmpty() && disallowedAdded.add(clean)) {
                        try {
                            builder.addDisallowedApplication(clean)
                        } catch (_: PackageManager.NameNotFoundException) {
                            // App uninstalled; skip safely
                        }
                    }
                }
            }
            "allow" -> {
                val allowed = perAppPackages.map { it.trim() }.filter {
                    it.isNotEmpty() &&
                        it != packageName &&
                        !(protectCatLink && it == CATLINK_PACKAGE_NAME)
                }
                if (allowed.isEmpty()) {
                    // Fail-Closed: never silently fall back to global proxy when allow-list is empty
                    logStore.append("VPN", "ERR:ALLOWLIST_EMPTY")
                    return null
                }
                // Android forbids mixing addAllowedApplication and addDisallowedApplication on the same Builder;
                // rebuild cleanly with allow-list only (omitting packageName already excludes CatCloud itself!).
                val allowBuilder = configureBaseTunBuilder(Builder(), effectiveMtu, dynamicExcludeCidrs)
                var addedAny = false
                for (pkg in allowed) {
                    try {
                        allowBuilder.addAllowedApplication(pkg)
                        addedAny = true
                    } catch (_: PackageManager.NameNotFoundException) {
                        // Ignore uninstalled packages
                    }
                }
                if (!addedAny) {
                    // Fail-Closed: none of the configured allow-list packages are installed
                    logStore.append("VPN", "ERR:ALLOWLIST_EMPTY")
                    return null
                }
                return runCatching { allowBuilder.establish() }.getOrNull()
            }
        }
        return runCatching { builder.establish() }.getOrNull()
    }

    private fun isEligiblePhysicalCapabilities(caps: NetworkCapabilities?): Boolean {
        if (caps == null) return false
        return caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_RESTRICTED)
    }

    private fun rankPhysicalNetwork(caps: NetworkCapabilities): Int =
        computePhysicalNetworkRank(
            hasEthernet = caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET),
            hasWifi = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI),
            hasCellular = caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR),
            isValidated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
        )

    private fun selectBestPrimaryPhysicalNetwork(
        cm: ConnectivityManager?,
        excludeNetwork: Network? = null,
    ): Network? {
        if (cm == null) return null
        var bestNet: Network? = null
        var bestRank = Int.MIN_VALUE
        val candidates = LinkedHashMap<Long, Network>()
        cm.activeNetwork?.let { candidates[it.networkHandle] = it }
        @Suppress("DEPRECATION")
        cm.allNetworks.forEach { candidates[it.networkHandle] = it }
        for ((_, net) in candidates) {
            if (excludeNetwork != null && net.networkHandle == excludeNetwork.networkHandle) continue
            val caps = cm.getNetworkCapabilities(net) ?: continue
            if (!isEligiblePhysicalCapabilities(caps)) continue
            val rank = rankPhysicalNetwork(caps)
            if (rank > bestRank) {
                bestRank = rank
                bestNet = net
            }
        }
        return bestNet
    }

    private fun hasAnyPhysicalInternetNetwork(
        cm: ConnectivityManager?,
        lostNetwork: Network? = null,
    ): Boolean = selectBestPrimaryPhysicalNetwork(cm, excludeNetwork = lostNetwork) != null

    private fun registerRuntimeObservers(initialDnsCsv: String = "") {
        synchronized(networkMonitorLock) {
            if (!networkCallbackRegistered) {
                val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
                if (cm != null) {
                    vpnStartedElapsedMs = SystemClock.elapsedRealtime()
                    trackedPhysicalNetworks.clear()
                    val initialPrimary = selectBestPrimaryPhysicalNetwork(cm)
                    activePrimaryPhysicalHandle = initialPrimary?.networkHandle ?: OFFLINE_NETWORK_HANDLE
                    val baselineDns = initialPrimary?.let { net ->
                        cm.getLinkProperties(net)?.let { extractDnsCsv(it) }
                    }.orEmpty().ifEmpty {
                        normalizeSortedDnsList(initialDnsCsv.split(','))
                    }
                    lastAppliedDnsCsv = baselineDns

                    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
                        @Suppress("DEPRECATION")
                        for (net in cm.allNetworks) {
                            val caps = cm.getNetworkCapabilities(net) ?: continue
                            if (isEligiblePhysicalCapabilities(caps)) {
                                trackedPhysicalNetworks[net.networkHandle] = net
                            }
                        }
                    }

                    val thread = HandlerThread("catcloud-netmon").apply { start() }
                    val handler = Handler(thread.looper)
                    netMonitorThread = thread
                    netMonitorHandler = handler

                    // Strictly omit NET_CAPABILITY_VALIDATED from NetworkRequest so captive/campus
                    // Wi-Fi networks remain reachable; NOT_RESTRICTED filters out 5G/LTE IMS/MMS.
                    val req = NetworkRequest.Builder()
                        .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                        .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                        .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_RESTRICTED)
                        .build()
                    val registered = runCatching {
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                            Api31NetworkHelper.registerBestMatching(cm, req, networkCallback, handler)
                        } else {
                            cm.registerNetworkCallback(req, networkCallback, handler)
                        }
                        true
                    }.getOrDefault(false)
                    if (registered) {
                        networkCallbackRegistered = true
                    } else {
                        handler.removeCallbacksAndMessages(null)
                        netMonitorHandler = null
                        thread.quitSafely()
                        netMonitorThread = null
                    }
                }
            }
        }
        if (!screenReceiverRegistered) {
            val filter = IntentFilter().apply {
                addAction(Intent.ACTION_SCREEN_OFF)
                addAction(Intent.ACTION_SCREEN_ON)
            }
            runCatching {
                ContextCompat.registerReceiver(this, screenStateReceiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED)
                screenReceiverRegistered = true
            }
        }
    }

    private fun unregisterRuntimeObservers() {
        synchronized(networkMonitorLock) {
            pendingResetRunnable?.let { r -> netMonitorHandler?.removeCallbacks(r) }
            pendingResetRunnable = null
            if (networkCallbackRegistered) {
                val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
                runCatching { cm?.unregisterNetworkCallback(networkCallback) }
                networkCallbackRegistered = false
            }
            netMonitorHandler?.removeCallbacksAndMessages(null)
            netMonitorHandler = null
            netMonitorThread?.quitSafely()
            netMonitorThread = null
            trackedPhysicalNetworks.clear()
            activePrimaryPhysicalHandle = null
            lastAppliedDnsCsv = ""
            vpnStartedElapsedMs = 0L
        }
        if (screenReceiverRegistered) {
            runCatching { unregisterReceiver(screenStateReceiver) }
            screenReceiverRegistered = false
        }
    }

    private fun handlePhysicalNetworkEvent(
        network: Network,
        linkProperties: LinkProperties?,
        capabilities: NetworkCapabilities? = null,
    ) {
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        synchronized(networkMonitorLock) {
            if (!running || !networkCallbackRegistered) return
            val caps = capabilities ?: cm.getNetworkCapabilities(network)
            val eligible = isEligiblePhysicalCapabilities(caps)

            val primaryNet: Network = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                if (!eligible) return
                network
            } else {
                val handle = network.networkHandle
                if (eligible) {
                    trackedPhysicalNetworks[handle] = network
                } else {
                    trackedPhysicalNetworks.remove(handle)
                }
                pickBestTrackedPrimaryLocked(cm) ?: return
            }

            watchdogRunner.engine.setNetworkAvailable(true)

            val primaryHandle = primaryNet.networkHandle
            val lp = if (primaryHandle == network.networkHandle && linkProperties != null) {
                linkProperties
            } else {
                cm.getLinkProperties(primaryNet)
            }
            val newDnsCsv = lp?.let { extractDnsCsv(it) }.orEmpty()
            val elapsedSinceStart = (SystemClock.elapsedRealtime() - vpnStartedElapsedMs).coerceAtLeast(0L)

            val action = evaluatePrimaryNetworkTransition(
                previousHandle = activePrimaryPhysicalHandle,
                newHandle = primaryHandle,
                previousSortedDns = lastAppliedDnsCsv,
                newSortedDns = newDnsCsv,
                elapsedSinceStartMs = elapsedSinceStart,
            )

            val prevHandle = activePrimaryPhysicalHandle
            activePrimaryPhysicalHandle = primaryHandle

            when (action) {
                NetworkTransitionAction.IGNORE -> Unit
                NetworkTransitionAction.UPDATE_DNS_ONLY -> {
                    if (newDnsCsv.isNotEmpty()) {
                        lastAppliedDnsCsv = newDnsCsv
                        if (MihomoBridge.isLoaded()) {
                            MihomoBridge.nativeUpdateSystemDns(newDnsCsv)
                            logStore.append("VPN", "Primary physical DNS updated without resetting active connections")
                        }
                    }
                }
                NetworkTransitionAction.SCHEDULE_RESET_AND_UPDATE_DNS -> {
                    if (newDnsCsv.isNotEmpty() && newDnsCsv != lastAppliedDnsCsv) {
                        lastAppliedDnsCsv = newDnsCsv
                        if (MihomoBridge.isLoaded()) {
                            MihomoBridge.nativeUpdateSystemDns(newDnsCsv)
                        }
                    }
                    scheduleDebouncedNetworkResetLocked(prevHandle, primaryHandle)
                }
            }
        }
    }

    private fun handlePhysicalNetworkLost(network: Network) {
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        synchronized(networkMonitorLock) {
            if (!running || !networkCallbackRegistered) return
            val lostHandle = network.networkHandle
            trackedPhysicalNetworks.remove(lostHandle)

            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
                val nextPrimary = pickBestTrackedPrimaryLocked(cm)
                if (nextPrimary != null) {
                    watchdogRunner.engine.setNetworkAvailable(true)
                    val nextHandle = nextPrimary.networkHandle
                    val nextDns = cm?.getLinkProperties(nextPrimary)?.let { extractDnsCsv(it) }.orEmpty()
                    val elapsed = (SystemClock.elapsedRealtime() - vpnStartedElapsedMs).coerceAtLeast(0L)
                    val action = evaluatePrimaryNetworkTransition(
                        previousHandle = activePrimaryPhysicalHandle,
                        newHandle = nextHandle,
                        previousSortedDns = lastAppliedDnsCsv,
                        newSortedDns = nextDns,
                        elapsedSinceStartMs = elapsed,
                    )
                    val prevHandle = activePrimaryPhysicalHandle
                    activePrimaryPhysicalHandle = nextHandle
                    if (nextDns.isNotEmpty() && nextDns != lastAppliedDnsCsv) {
                        lastAppliedDnsCsv = nextDns
                        if (MihomoBridge.isLoaded()) {
                            MihomoBridge.nativeUpdateSystemDns(nextDns)
                        }
                    }
                    if (action == NetworkTransitionAction.SCHEDULE_RESET_AND_UPDATE_DNS) {
                        scheduleDebouncedNetworkResetLocked(prevHandle, nextHandle)
                    }
                    return
                }
            }

            val hasAnyPhysical = hasAnyPhysicalInternetNetwork(cm, lostNetwork = network)
            watchdogRunner.engine.setNetworkAvailable(hasAnyPhysical)
            if (!hasAnyPhysical) {
                pendingResetRunnable?.let { r -> netMonitorHandler?.removeCallbacks(r) }
                pendingResetRunnable = null
                activePrimaryPhysicalHandle = OFFLINE_NETWORK_HANDLE
                logStore.append("VPN", "Network lost; suspending dual-origin watchdog")
            }
        }
    }

    private fun pickBestTrackedPrimaryLocked(cm: ConnectivityManager?): Network? {
        if (cm == null) return null
        var bestNet: Network? = null
        var bestRank = Int.MIN_VALUE
        val staleHandles = ArrayList<Long>()
        for ((handle, net) in trackedPhysicalNetworks) {
            val caps = cm.getNetworkCapabilities(net)
            if (!isEligiblePhysicalCapabilities(caps)) {
                staleHandles.add(handle)
                continue
            }
            val rank = rankPhysicalNetwork(caps!!)
            if (rank > bestRank) {
                bestRank = rank
                bestNet = net
            }
        }
        staleHandles.forEach { trackedPhysicalNetworks.remove(it) }
        return bestNet
    }

    private fun scheduleDebouncedNetworkResetLocked(previousHandle: Long?, newHandle: Long) {
        val handler = netMonitorHandler ?: return
        pendingResetRunnable?.let { handler.removeCallbacks(it) }
        val runnable = Runnable {
            synchronized(networkMonitorLock) {
                pendingResetRunnable = null
                if (!running || !networkCallbackRegistered || !MihomoBridge.isLoaded()) return@Runnable
                val elapsed = (SystemClock.elapsedRealtime() - vpnStartedElapsedMs).coerceAtLeast(0L)
                if (elapsed < STARTUP_NETWORK_GRACE_WINDOW_MS) return@Runnable
                val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
                val best = selectBestPrimaryPhysicalNetwork(cm)
                val freshDns = best?.let { cm?.getLinkProperties(it) }?.let { extractDnsCsv(it) }.orEmpty()
                if (freshDns.isNotEmpty() && freshDns != lastAppliedDnsCsv) {
                    lastAppliedDnsCsv = freshDns
                    MihomoBridge.nativeUpdateSystemDns(freshDns)
                }
                MihomoBridge.nativeResetNetwork()
                logStore.append(
                    "VPN",
                    "Primary physical network switched ($previousHandle -> $newHandle); reset core sockets after ${NETWORK_RESET_DEBOUNCE_MS}ms debounce",
                )
            }
        }
        pendingResetRunnable = runnable
        handler.postDelayed(runnable, NETWORK_RESET_DEBOUNCE_MS)
    }

    private fun collectActivePhysicalDnsCsv(): String {
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: return FALLBACK_PHYSICAL_DNS
        val primary = selectBestPrimaryPhysicalNetwork(cm)
        if (primary != null) {
            cm.getLinkProperties(primary)?.let { lp ->
                val csv = extractDnsCsv(lp)
                if (csv.isNotEmpty()) return csv
            }
        }
        @Suppress("DEPRECATION")
        for (net in cm.allNetworks) {
            val caps = cm.getNetworkCapabilities(net) ?: continue
            if (!isEligiblePhysicalCapabilities(caps)) continue
            val lp = cm.getLinkProperties(net) ?: continue
            val csv = extractDnsCsv(lp)
            if (csv.isNotEmpty()) return csv
        }
        return FALLBACK_PHYSICAL_DNS
    }

    private fun extractDnsCsv(lp: LinkProperties): String =
        normalizeSortedDnsList(
            lp.dnsServers
                .filterIsInstance<Inet4Address>()
                .mapNotNull { it.hostAddress }
        )

    private fun resolveSafeConfigFile(configPath: String): File? {
        if (configPath.isBlank()) return null
        val file = runCatching { File(configPath).canonicalFile }.getOrNull() ?: return null
        val rootDir = runCatching { filesDir.canonicalFile }.getOrNull() ?: return null
        val prefix = rootDir.path.trimEnd(File.separatorChar) + File.separator
        if (!file.path.startsWith(prefix)) return null
        return if (file.isFile) file else null
    }

    private fun allocateLoopbackPort(): Int {
        val prevPort = lastAllocatedRestPort.takeIf { it > 0 } ?: restPort
        var fallbackCandidate = 0
        repeat(5) {
            val cand = runCatching {
                ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { it.localPort }
            }.getOrDefault(0)
            if (cand in 1..65535) {
                fallbackCandidate = cand
                if (cand != prevPort) {
                    lastAllocatedRestPort = cand
                    return cand
                }
            }
        }
        val finalPort = if (fallbackCandidate in 1..65535) {
            fallbackCandidate
        } else if (prevPort == 29090) {
            29091
        } else {
            29090
        }
        lastAllocatedRestPort = finalPort
        return finalPort
    }

    private fun generateRandomHexSecret(bytesLen: Int): String {
        val buf = ByteArray(bytesLen)
        SecureRandom().nextBytes(buf)
        return NodeFingerprint.toHexLower(buf)
    }

    private fun failAndReturn(err: String, stopService: Boolean = !running): String {
        val shouldTeardown = stopService || !running
        lastError = err
        logStore.append("VPN", "Error: $err")
        if (shouldTeardown) {
            running = false
            watchdogRunner.stop()
            unregisterRuntimeObservers()
            stateText = "error"
            restPort = 0
            restSecret = ""
            controllerGroupName = ""
            mixedPort = 0
            mixedSecret = ""
            bypassDomesticAppsDirect = false
            activeExcludeCidrs = emptyList()
            startedAtMs = 0L
            watchdogStatus = "idle"
            requestTileRefresh()
            stopForegroundCompat()
            stopSelf()
        }
        return err
    }

    private fun buildStatusJson(): String {
        val uptimeSec = if (running && startedAtMs > 0L) {
            ((System.currentTimeMillis() - startedAtMs) / 1000L).coerceAtLeast(0L)
        } else {
            0L
        }
        return JSONObject().apply {
            put("running", running)
            put("state", stateText)
            put("rest_port", restPort)
            put("rest_secret", restSecret)
            put("active_node_name", activeNodeName)
            put("controller_group_name", controllerGroupName)
            put("active_node_count", activeNodeCount)
            put("mixed_port", mixedPort)
            put("mixed_secret", mixedSecret)
            put("tun_mtu", activeTunMtu)
            put("tun_stack", activeTunStack)
            put("route_mode", currentRouteMode)
            put("uptime_sec", uptimeSec)
            put("watchdog_status", watchdogStatus)
            put("last_error", lastError ?: "")
        }.toString()
    }

    private fun enforceSameUid() {
        if (Binder.getCallingUid() != Process.myUid()) {
            throw SecurityException("Unauthorized cross-UID IPC caller")
        }
    }

    private fun ensureNotificationChannel() {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
        val channel = NotificationChannel(
            NOTIFICATION_CHANNEL_ID,
            getString(R.string.vpn_notification_channel_name),
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = getString(R.string.vpn_notification_channel_desc)
            setShowBadge(false)
        }
        nm.createNotificationChannel(channel)
    }

    private fun buildNotification(title: String, subtitle: String): Notification {
        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val contentPi = PendingIntent.getActivity(
            this,
            1,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val stopIntent = Intent(this, CatCloudVpnService::class.java).setAction(ACTION_STOP)
        val stopPi = PendingIntent.getForegroundService(
            this,
            2,
            stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        return Notification.Builder(this, NOTIFICATION_CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_notif_catcloud)
            .setContentTitle(title)
            .setContentText(subtitle.ifBlank { "独立加密代理隧道运行中" })
            .setOngoing(true)
            .setContentIntent(contentPi)
            .addAction(
                Notification.Action.Builder(
                    null as android.graphics.drawable.Icon?,
                    getString(R.string.vpn_notification_action_stop),
                    stopPi,
                ).build()
            )
            .build()
    }

    private fun startForegroundCompat(notification: Notification) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun updateNotification(title: String, subtitle: String) {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
        nm.notify(NOTIFICATION_ID, buildNotification(title, subtitle))
    }

    private fun stopForegroundCompat() {
        stopForeground(STOP_FOREGROUND_REMOVE)
    }

    private fun requestTileRefresh() {
        runCatching {
            TileService.requestListeningState(this, ComponentName(this, CatCloudTileService::class.java))
        }
    }

    companion object {
        const val ACTION_START_FROM_SNAPSHOT = "io.github.jurybu.catcloud.action.START_FROM_SNAPSHOT"
        const val ACTION_STOP = "io.github.jurybu.catcloud.action.STOP_VPN"
        const val CATLINK_PACKAGE_NAME = "io.github.jurybu.catlink"

        const val TUN_ADDR_V4 = "172.19.0.1"
        const val TUN_PREFIX_V4 = 30
        const val TUN_DNS_V4 = "172.19.0.2"
        const val TUN_ADDR_V6 = "fdfe:dcba:9876::1"
        const val TUN_PREFIX_V6 = 126
        const val TUN_DNS_V6 = "fdfe:dcba:9876::2"
        const val DEFAULT_TUN_MTU = 1500
        const val DEFAULT_TUN_STACK = "gvisor"
        const val STARTUP_NETWORK_GRACE_WINDOW_MS = 3_500L
        const val NETWORK_RESET_DEBOUNCE_MS = 1_500L
        internal const val OFFLINE_NETWORK_HANDLE = -1L

        /**
         * 42 strictly domestic mainstream Android applications physically bypassed from TUN
         * when `# catcloud-bypass-domestic-apps: true` is active in RULE mode.
         */
        val DOMESTIC_DIRECT_APP_PACKAGES: List<String> = listOf(
            // IM / office
            "com.tencent.mobileqq",
            "com.tencent.tim",
            "com.tencent.mm",
            "com.tencent.wework",
            "com.alibaba.android.rimet",
            "com.ss.android.lark",
            "com.tencent.wemeet.app",
            // Payment / e-commerce / travel
            "com.eg.android.AlipayGphone",
            "com.taobao.taobao",
            "com.tmall.wireless",
            "com.jingdong.app.mall",
            "com.xunmeng.pinduoduo",
            "com.sankuai.meituan",
            "me.ele",
            "com.taobao.idlefish",
            "com.unionpay",
            "com.MobileTicket",
            "com.sdu.didi.psnger",
            "ctrip.android.view",
            // Maps / navigation
            "com.autonavi.minimap",
            "com.baidu.BaiduMap",
            "com.tencent.map",
            // Domestic audio / video / social / cloud storage
            "tv.danmaku.bili",
            "com.netease.cloudmusic",
            "com.tencent.qqmusic",
            "com.kugou.android",
            "com.ss.android.ugc.aweme",
            "com.smile.gifmaker",
            "com.xingin.xhs",
            "com.zhihu.android",
            "com.sina.weibo",
            "com.baidu.searchbox",
            "com.qiyi.video",
            "com.tencent.qqlive",
            "com.youku.phone",
            "com.douban.frodo",
            "com.dragon.read",
            "com.baidu.netdisk",
            "com.alicloud.databox",
            "com.quark.browser",
            // Domestic app stores
            "cn.nubia.neostore",
            "com.huawei.appmarket",
        )

        /**
         * Private/LAN/link-local/multicast prefixes excluded on API 33+.
         * Intentionally omits `172.16.0.0/12` (preserves TUN `172.19.0.1/30` & DNS `172.19.0.2`)
         * and `fc00::/7` (preserves IPv6 TUN `fdfe:dcba:9876::1/126` & DNS `fdfe:dcba:9876::2`;
         * Mihomo rules still keep LAN `fc00::/7` DIRECT after DNS hijack).
         */
        val EXCLUDED_PRIVATE_CIDRS: List<String> = listOf(
            "10.0.0.0/8",
            "192.168.0.0/16",
            "169.254.0.0/16",
            "224.0.0.0/4",
            "255.255.255.255/32",
            "fe80::/10",
            "ff00::/8",
        )

        private const val FALLBACK_PHYSICAL_DNS = "223.5.5.5,1.12.12.12"
        private const val NOTIFICATION_CHANNEL_ID = "catcloud_vpn_tunnel"
        private const val NOTIFICATION_ID = 10443

        private val crashHandlerInstalled = AtomicBoolean(false)

        private fun installProcessCrashHandler(logDir: File) {
            if (!crashHandlerInstalled.compareAndSet(false, true)) return
            val prev = Thread.getDefaultUncaughtExceptionHandler()
            Thread.setDefaultUncaughtExceptionHandler { thread, throwable ->
                runCatching {
                    LogRingStore.writeCrashReport(logDir, "vpn", throwable)
                }
                prev?.uncaughtException(thread, throwable)
            }
        }

        private fun clampTunMtu(mtu: Int): Int = if (mtu in 1280..9000) mtu else DEFAULT_TUN_MTU

        @RequiresApi(Build.VERSION_CODES.TIRAMISU)
        private object Api33TunHelper {
            fun applyExcludeRoutes(
                builder: VpnService.Builder,
                staticPrivateCidrs: List<String>,
                dynamicPublicCidrs: List<String>,
            ) {
                for (cidr in staticPrivateCidrs) {
                    applySingleExclude(builder, cidr)
                }
                val appliedDynamic = LinkedHashSet<String>()
                for (raw in dynamicPublicCidrs) {
                    if (appliedDynamic.size >= ConfigCompiler.MAX_DYNAMIC_EXCLUDE_CIDRS) break
                    val safe = ConfigCompiler.validateSafePublicExcludeCidr(raw) ?: continue
                    if (appliedDynamic.add(safe)) {
                        applySingleExclude(builder, safe)
                    }
                }
            }

            private fun applySingleExclude(builder: VpnService.Builder, cidr: String) {
                runCatching {
                    val slash = cidr.indexOf('/')
                    if (slash <= 0) return
                    val ipBytes = ConfigCompiler.parseLiteralIpBytesForExclude(cidr.substring(0, slash)) ?: return
                    val prefixLen = cidr.substring(slash + 1).toInt()
                    val addr = InetAddress.getByAddress(ipBytes)
                    builder.excludeRoute(IpPrefix(addr, prefixLen))
                }
            }
        }

        @RequiresApi(Build.VERSION_CODES.S)
        private object Api31NetworkHelper {
            fun registerBestMatching(
                cm: ConnectivityManager,
                request: NetworkRequest,
                callback: ConnectivityManager.NetworkCallback,
                handler: Handler,
            ) {
                cm.registerBestMatchingNetworkCallback(request, callback, handler)
            }
        }

        internal enum class NetworkTransitionAction {
            IGNORE,
            UPDATE_DNS_ONLY,
            SCHEDULE_RESET_AND_UPDATE_DNS,
        }

        internal fun computePhysicalNetworkRank(
            hasEthernet: Boolean,
            hasWifi: Boolean,
            hasCellular: Boolean,
            isValidated: Boolean,
        ): Int {
            val tier = when {
                hasEthernet -> 30
                hasWifi -> 20
                hasCellular -> 10
                else -> 5
            }
            return tier + if (isValidated) 1 else 0
        }

        internal fun normalizeSortedDnsList(rawServers: Iterable<String>): String =
            rawServers
                .map { it.trim() }
                .filter {
                    it.isNotEmpty() &&
                        it != TUN_DNS_V4 &&
                        it != TUN_ADDR_V4 &&
                        it != TUN_DNS_V6 &&
                        it != TUN_ADDR_V6 &&
                        !it.startsWith("127.") &&
                        it != "::1"
                }
                .distinct()
                .sorted()
                .joinToString(",")

        internal fun evaluatePrimaryNetworkTransition(
            previousHandle: Long?,
            newHandle: Long?,
            previousSortedDns: String,
            newSortedDns: String,
            elapsedSinceStartMs: Long,
            graceWindowMs: Long = STARTUP_NETWORK_GRACE_WINDOW_MS,
        ): NetworkTransitionAction {
            if (newHandle == null) return NetworkTransitionAction.IGNORE
            val handleChanged = previousHandle != null && previousHandle != newHandle
            val dnsChanged = newSortedDns.isNotEmpty() && newSortedDns != previousSortedDns
            if (elapsedSinceStartMs < graceWindowMs) {
                return if (dnsChanged) NetworkTransitionAction.UPDATE_DNS_ONLY else NetworkTransitionAction.IGNORE
            }
            return when {
                handleChanged -> NetworkTransitionAction.SCHEDULE_RESET_AND_UPDATE_DNS
                dnsChanged -> NetworkTransitionAction.UPDATE_DNS_ONLY
                else -> NetworkTransitionAction.IGNORE
            }
        }

        data class YamlHeaderMeta(
            val tunStack: String = DEFAULT_TUN_STACK,
            val protectCatLink: Boolean = true,
            val bypassDomesticApps: Boolean = false,
            val excludeCidrs: List<String> = emptyList(),
            val preaccelEnabled: Boolean = false,
            val preaccelAutoFailover: Boolean = true,
            val preaccelManualPinned: Boolean = false,
            val chainGroups: List<String> = emptyList(),
            val fallbackPoolMap: Map<String, String> = emptyMap(),
        )

        private const val MAX_YAML_HEADER_SCAN_LINES = 24

        private val MIXED_PORT_LINE_RE = Regex("^mixed-port:\\s*['\"]?(\\d{1,5})['\"]?(?:\\s+#.*)?$")
        private val AUTH_INLINE_RE = Regex("catcloud:([^\\s'\",\\]]+)")
        private val TUN_STACK_COMMENT_RE = Regex("^#\\s*catcloud-tun-stack:\\s*([A-Za-z0-9_-]+)\\s*$", RegexOption.IGNORE_CASE)
        private val PROTECT_CATLINK_COMMENT_RE = Regex("^#\\s*catcloud-protect-catlink:\\s*(true|false)\\s*$", RegexOption.IGNORE_CASE)
        private val BYPASS_DOMESTIC_APPS_COMMENT_RE = Regex("^#\\s*catcloud-bypass-domestic-apps:\\s*(true|false|1|0)\\s*$", RegexOption.IGNORE_CASE)
        private val EXCLUDE_CIDRS_COMMENT_RE = Regex("^#\\s*catcloud-exclude-cidrs:\\s*(.*?)\\s*$", RegexOption.IGNORE_CASE)
        private val PREACCEL_ENABLED_COMMENT_RE = Regex("^#\\s*catcloud-preaccel-enabled:\\s*(true|false|1|0)\\s*$", RegexOption.IGNORE_CASE)
        private val PREACCEL_FAILOVER_COMMENT_RE = Regex("^#\\s*catcloud-preaccel-failover:\\s*(true|false|1|0)\\s*$", RegexOption.IGNORE_CASE)
        private val PREACCEL_PINNED_COMMENT_RE = Regex("^#\\s*catcloud-preaccel-pinned:\\s*(true|false|1|0)\\s*$", RegexOption.IGNORE_CASE)
        private val CHAIN_GROUPS_COMMENT_RE = Regex("^#\\s*catcloud-chain-groups:\\s*(.*?)\\s*$", RegexOption.IGNORE_CASE)
        private val FALLBACK_POOL_COMMENT_RE = Regex("^#\\s*catcloud-fallback-pool:\\s*(.*?)\\s*$", RegexOption.IGNORE_CASE)

        private fun parseHeaderBool(raw: String): Boolean =
            raw.equals("true", ignoreCase = true) || raw == "1"

        private fun parseBase64JsonStringList(rawBase64: String): List<String> {
            val encoded = rawBase64.trim()
            if (encoded.isEmpty()) return emptyList()
            return runCatching {
                val decoded = String(Base64.getDecoder().decode(encoded), Charsets.UTF_8)
                val arr = JSONArray(decoded)
                val out = LinkedHashSet<String>()
                for (i in 0 until arr.length()) {
                    if (arr.isNull(i)) continue
                    val item = (arr.opt(i) as? String)?.trim().orEmpty()
                    if (item.isNotEmpty()) {
                        out.add(item)
                    }
                }
                out.toList()
            }.getOrDefault(emptyList())
        }

        private fun parseBase64JsonStringMap(rawBase64: String): Map<String, String> {
            val encoded = rawBase64.trim()
            if (encoded.isEmpty()) return emptyMap()
            return runCatching {
                val decoded = String(Base64.getDecoder().decode(encoded), Charsets.UTF_8)
                val obj = JSONObject(decoded)
                val out = LinkedHashMap<String, String>()
                val keys = obj.keys()
                while (keys.hasNext()) {
                    val rawKey = keys.next()
                    if (rawKey == null || obj.isNull(rawKey)) continue
                    val key = rawKey.trim()
                    val value = (obj.opt(rawKey) as? String)?.trim().orEmpty()
                    if (key.isNotEmpty() && value.isNotEmpty()) {
                        out[key] = value
                    }
                }
                out.toMap()
            }.getOrDefault(emptyMap())
        }

        /**
         * Parse zero-AIDL header metadata comments emitted at the top of `runtime_config.yaml`.
         */
        internal fun extractYamlHeaderMeta(yamlText: String): YamlHeaderMeta {
            var stack = DEFAULT_TUN_STACK
            var protectCatLink = true
            var bypassDomesticApps = false
            val excludeCidrs = LinkedHashSet<String>()
            var preaccelEnabled = false
            var preaccelAutoFailover = true
            var preaccelManualPinned = false
            var chainGroups: List<String> = emptyList()
            var fallbackPoolMap: Map<String, String> = emptyMap()
            var scannedLines = 0
            for (rawLine in yamlText.lineSequence()) {
                val trimmed = rawLine.trim()
                if (trimmed.isEmpty()) continue
                if (!trimmed.startsWith("#")) break
                scannedLines++
                if (scannedLines > MAX_YAML_HEADER_SCAN_LINES) break
                TUN_STACK_COMMENT_RE.matchEntire(trimmed)?.let { m ->
                    stack = ConfigCompiler.normalizeTunStack(m.groupValues[1])
                }
                PROTECT_CATLINK_COMMENT_RE.matchEntire(trimmed)?.let { m ->
                    protectCatLink = !m.groupValues[1].equals("false", ignoreCase = true)
                }
                BYPASS_DOMESTIC_APPS_COMMENT_RE.matchEntire(trimmed)?.let { m ->
                    bypassDomesticApps = parseHeaderBool(m.groupValues[1])
                }
                EXCLUDE_CIDRS_COMMENT_RE.matchEntire(trimmed)?.let { m ->
                    val rawList = m.groupValues[1]
                    for (token in rawList.split(',')) {
                        if (excludeCidrs.size >= ConfigCompiler.MAX_DYNAMIC_EXCLUDE_CIDRS) break
                        ConfigCompiler.validateSafePublicExcludeCidr(token)?.let { excludeCidrs.add(it) }
                    }
                }
                PREACCEL_ENABLED_COMMENT_RE.matchEntire(trimmed)?.let { m ->
                    preaccelEnabled = parseHeaderBool(m.groupValues[1])
                }
                PREACCEL_FAILOVER_COMMENT_RE.matchEntire(trimmed)?.let { m ->
                    preaccelAutoFailover = parseHeaderBool(m.groupValues[1])
                }
                PREACCEL_PINNED_COMMENT_RE.matchEntire(trimmed)?.let { m ->
                    preaccelManualPinned = parseHeaderBool(m.groupValues[1])
                }
                CHAIN_GROUPS_COMMENT_RE.matchEntire(trimmed)?.let { m ->
                    chainGroups = parseBase64JsonStringList(m.groupValues[1])
                }
                FALLBACK_POOL_COMMENT_RE.matchEntire(trimmed)?.let { m ->
                    fallbackPoolMap = parseBase64JsonStringMap(m.groupValues[1])
                }
            }
            return YamlHeaderMeta(
                tunStack = stack,
                protectCatLink = protectCatLink,
                bypassDomesticApps = bypassDomesticApps,
                excludeCidrs = excludeCidrs.toList(),
                preaccelEnabled = preaccelEnabled,
                preaccelAutoFailover = preaccelAutoFailover,
                preaccelManualPinned = preaccelManualPinned,
                chainGroups = chainGroups,
                fallbackPoolMap = fallbackPoolMap,
            )
        }

        /**
         * Build sanitized `dumpsys activity service` report for non-root release debugging.
         * Strictly omits `restSecret`, `mixedSecret`, credentials, and raw proxy definitions.
         */
        internal fun formatSanitizedDumpReport(
            version: String,
            running: Boolean,
            state: String,
            uptimeSec: Long,
            tunMtu: Int,
            tunStack: String,
            perAppMode: String,
            protectCatLinkDirect: Boolean,
            activeNodeName: String,
            controllerGroupName: String,
            activeNodeCount: Int,
            watchdogStatus: String,
            lastError: String?,
            heapUsedMiB: Long,
            heapMaxMiB: Long,
            totalPssKiB: Int,
            crashReports: String,
            recentLogs: List<String>,
            routeMode: String = "single",
            perAppPackagesCount: Int = 0,
            bypassDomesticAppsDirect: Boolean = false,
        ): String = buildString {
            appendLine("=== CatCloudVpnService Dump (Sanitized) ===")
            appendLine("version=$version")
            appendLine("running=$running state=$state uptimeSec=$uptimeSec")
            appendLine("tunMtu=$tunMtu tunStack=$tunStack routeMode=$routeMode perAppMode=$perAppMode($perAppPackagesCount) protectCatLinkDirect=$protectCatLinkDirect bypassDomesticAppsDirect=$bypassDomesticAppsDirect")
            appendLine(
                "activeNodeName=${LogRingStore.sanitizeLine(activeNodeName)} " +
                    "controllerGroupName=${LogRingStore.sanitizeLine(controllerGroupName)} " +
                    "activeNodeCount=$activeNodeCount"
            )
            appendLine("watchdogStatus=${LogRingStore.sanitizeLine(watchdogStatus)}")
            appendLine("lastError=${if (lastError.isNullOrBlank()) "(none)" else LogRingStore.sanitizeLine(lastError)}")
            val pssStr = if (totalPssKiB >= 0) "${totalPssKiB / 1024}MiB (${totalPssKiB}KiB)" else "unavailable"
            appendLine("memory: javaHeapUsed=${heapUsedMiB}MiB/${heapMaxMiB}MiB totalPss=$pssStr")
            appendLine("--- Last Crash Reports ---")
            if (crashReports.isBlank()) {
                appendLine("(none)")
            } else {
                appendLine(crashReports)
            }
            appendLine("--- Merged Recent Logs (${recentLogs.size}) ---")
            for (line in recentLogs) {
                appendLine(LogRingStore.sanitizeLine(line))
            }
        }

        /**
         * Extract top-level `mixed-port:` and `catcloud:<secret>` authentication credential
         * from compiled Mihomo YAML without allocating a full YAML AST inside `:vpn`.
         */
        internal fun extractLoopbackMixedConfig(yamlText: String): Pair<Int, String> {
            var parsedPort = 0
            var parsedSecret = ""
            var inAuthSection = false

            for (rawLine in yamlText.lineSequence()) {
                val trimmed = rawLine.trim()
                if (trimmed.isEmpty() || trimmed.startsWith("#")) continue

                if (inAuthSection && trimmed.startsWith("-")) {
                    val item = trimmed.removePrefix("-").trim()
                        .removeSurrounding("\"").removeSurrounding("'").trim()
                    if (item.startsWith("catcloud:")) {
                        val cand = item.substringAfter("catcloud:").trim()
                        if (cand.isNotEmpty() && parsedSecret.isEmpty()) {
                            parsedSecret = cand
                        }
                    }
                    continue
                }

                val isTopLevel = !rawLine[0].isWhitespace()
                if (isTopLevel) {
                    inAuthSection = false
                    val portMatch = MIXED_PORT_LINE_RE.matchEntire(trimmed)
                    if (portMatch != null) {
                        val p = portMatch.groupValues[1].toIntOrNull() ?: 0
                        if (p in 1..65535) parsedPort = p
                        continue
                    }
                    if (trimmed.startsWith("authentication:")) {
                        val rest = trimmed.removePrefix("authentication:").trim()
                        if (rest.isEmpty()) {
                            inAuthSection = true
                        } else {
                            AUTH_INLINE_RE.find(rest)?.groupValues?.getOrNull(1)?.trim()?.let { s ->
                                if (s.isNotEmpty() && parsedSecret.isEmpty()) parsedSecret = s
                            }
                        }
                    }
                }
            }

            return if (parsedPort in 1..65535) parsedPort to parsedSecret else 0 to ""
        }
    }
}
