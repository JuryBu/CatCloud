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
import android.os.IBinder
import android.os.ParcelFileDescriptor
import android.os.Process
import android.service.quicksettings.TileService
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
import org.json.JSONObject
import java.io.File
import java.io.FileDescriptor
import java.io.PrintWriter
import java.net.Inet4Address
import java.net.InetAddress
import java.net.ServerSocket
import java.security.SecureRandom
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

    private val protectCallback = object : ProtectCallback {
        override fun protect(fd: Int): Boolean = this@CatCloudVpnService.protect(fd)
    }

    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            if (!running) return
            watchdogRunner.engine.setNetworkAvailable(true)
            refreshPhysicalDnsAndReset(network)
        }

        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
            if (!running) return
            val dnsCsv = extractDnsCsv(linkProperties)
            if (dnsCsv.isNotEmpty() && MihomoBridge.isLoaded()) {
                MihomoBridge.nativeUpdateSystemDns(dnsCsv)
                MihomoBridge.nativeResetNetwork()
                logStore.append("VPN", "Network link updated, refreshed physical DNS")
            }
        }

        override fun onLost(network: Network) {
            if (!running) return
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            val hasAnyPhysical = hasAnyPhysicalInternetNetwork(cm, lostNetwork = network)
            watchdogRunner.engine.setNetworkAvailable(hasAnyPhysical)
            if (!hasAnyPhysical) {
                logStore.append("VPN", "Network lost; suspending dual-origin watchdog")
            }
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

        // Step 3: Build Android TUN interface (forced self-exclusion + CatLink lifeline + IPv6 + private route exclusions + dynamic MTU)
        val pfd = establishTunInterface(perAppMode, perAppPackages, effectiveMtu, effectiveProtectCatLink)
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
            val retryPfd = establishTunInterface(perAppMode, perAppPackages, effectiveMtu, effectiveProtectCatLink)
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
        currentRouteMode = effectiveRouteMode
        startedAtMs = System.currentTimeMillis()
        running = true
        stateText = "running"

        registerRuntimeObservers()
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
            "Tunnel started (nodes=$nodeCount, memLimitMiB=${memLimit / (1024 * 1024)}, perApp=$perAppMode, protectCatLink=$effectiveProtectCatLink, group=$resolvedGroupName, mtu=$effectiveMtu, tunStack=$appliedTunStack, routeMode=$effectiveRouteMode)",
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

        // Seamlessly rebuild TUN FD when effective MTU, TUN stack, or CatLink lifeline exclusion changes
        val needsTunRebuild = effectiveMtu != activeTunMtu ||
            effectiveTunStack != activeTunStack ||
            effectiveProtectCatLink != protectCatLinkDirect
        if (needsTunRebuild) {
            val newPfd = establishTunInterface(lastPerAppMode, lastPerAppPackages, effectiveMtu, effectiveProtectCatLink)
            if (newPfd == null) {
                runCatching { MihomoBridge.nativeSetTunStack(activeTunStack) }
                val err = "ERR:TUN_REBUILD_FAILED"
                lastError = err
                logStore.append("VPN", "TUN rebuild (mtu=$effectiveMtu, stack=$effectiveTunStack, protectCatLink=$effectiveProtectCatLink) failed: establishTunInterface returned null; kept active TUN")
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
                MihomoBridge.nativeResetNetwork()
                logStore.append("VPN", "Rebuilt TUN interface (mtu=$effectiveMtu, tunStack=$effectiveTunStack, protectCatLink=$effectiveProtectCatLink)")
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
        watchdogRunner.stop()
        unregisterRuntimeObservers()
        if (MihomoBridge.isLoaded() && (running || coreInitialized.get())) {
            runCatching { MihomoBridge.nativeStopTun() }
            runCatching { MihomoBridge.nativeForceGc() }
        }
        running = false
        stateText = "stopped"
        restPort = 0
        restSecret = ""
        controllerGroupName = ""
        mixedPort = 0
        mixedSecret = ""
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

    private fun configureBaseTunBuilder(builder: Builder, effectiveMtu: Int): Builder {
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

        // API 33+: exclude private/LAN/link-local/multicast routes from TUN so local devices & Wi-Fi
        // portals stay directly reachable. NEVER exclude 172.16.0.0/12 (preserves TUN 172.19.0.1/30 & DNS 172.19.0.2).
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            for (cidr in EXCLUDED_PRIVATE_CIDRS) {
                runCatching {
                    val slash = cidr.indexOf('/')
                    val addr = InetAddress.getByName(cidr.substring(0, slash))
                    val prefixLen = cidr.substring(slash + 1).toInt()
                    builder.excludeRoute(IpPrefix(addr, prefixLen))
                }
            }
        }
        return builder
    }

    private fun establishTunInterface(
        perAppMode: String,
        perAppPackages: Array<String>,
        tunMtu: Int,
        protectCatLink: Boolean = this.protectCatLinkDirect,
    ): ParcelFileDescriptor? {
        val effectiveMtu = clampTunMtu(tunMtu)
        val builder = configureBaseTunBuilder(Builder(), effectiveMtu)

        // Iron rule: unconditionally exclude self packageName to prevent VPN routing loop.
        runCatching { builder.addDisallowedApplication(packageName) }

        // Default VPN lifeline: keep CatLink direct in bypass & global modes unless YAML explicitly opts out.
        if (protectCatLink && !perAppMode.equals("allow", ignoreCase = true)) {
            runCatching { builder.addDisallowedApplication(CATLINK_PACKAGE_NAME) }
        }

        when (perAppMode.lowercase()) {
            "bypass" -> {
                for (pkg in perAppPackages) {
                    val clean = pkg.trim()
                    if (clean.isNotEmpty() && clean != packageName) {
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
                val allowBuilder = configureBaseTunBuilder(Builder(), effectiveMtu)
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

    private fun hasAnyPhysicalInternetNetwork(
        cm: ConnectivityManager?,
        lostNetwork: Network? = null,
    ): Boolean {
        if (cm == null) return false
        fun isOnlinePhysical(net: Network?): Boolean {
            if (net == null || net == lostNetwork) return false
            val caps = cm.getNetworkCapabilities(net) ?: return false
            return caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        }
        if (isOnlinePhysical(cm.activeNetwork)) return true
        return cm.allNetworks.any { isOnlinePhysical(it) }
    }

    private fun registerRuntimeObservers() {
        if (!networkCallbackRegistered) {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            if (cm != null) {
                val req = NetworkRequest.Builder()
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                    .build()
                runCatching {
                    cm.registerNetworkCallback(req, networkCallback)
                    networkCallbackRegistered = true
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
        if (networkCallbackRegistered) {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            runCatching { cm?.unregisterNetworkCallback(networkCallback) }
            networkCallbackRegistered = false
        }
        if (screenReceiverRegistered) {
            runCatching { unregisterReceiver(screenStateReceiver) }
            screenReceiverRegistered = false
        }
    }

    private fun refreshPhysicalDnsAndReset(network: Network) {
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        val lp = cm.getLinkProperties(network)
        val dnsCsv = lp?.let { extractDnsCsv(it) }?.ifEmpty { FALLBACK_PHYSICAL_DNS } ?: FALLBACK_PHYSICAL_DNS
        if (MihomoBridge.isLoaded()) {
            MihomoBridge.nativeUpdateSystemDns(dnsCsv)
            MihomoBridge.nativeResetNetwork()
            logStore.append("VPN", "Network switched; updated physical DNS & reset core sockets")
        }
    }

    private fun collectActivePhysicalDnsCsv(): String {
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: return FALLBACK_PHYSICAL_DNS
        val candidates = ArrayList<String>()
        val active = cm.activeNetwork
        if (active != null) {
            val caps = cm.getNetworkCapabilities(active)
            if (caps != null && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) {
                cm.getLinkProperties(active)?.let { lp ->
                    val csv = extractDnsCsv(lp)
                    if (csv.isNotEmpty()) return csv
                }
            }
        }
        for (net in cm.allNetworks) {
            val caps = cm.getNetworkCapabilities(net) ?: continue
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) continue
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
            val lp = cm.getLinkProperties(net) ?: continue
            val csv = extractDnsCsv(lp)
            if (csv.isNotEmpty()) candidates.add(csv)
        }
        return candidates.firstOrNull() ?: FALLBACK_PHYSICAL_DNS
    }

    private fun extractDnsCsv(lp: LinkProperties): String =
        lp.dnsServers
            .filterIsInstance<Inet4Address>()
            .mapNotNull { it.hostAddress }
            .filter { it != TUN_DNS_V4 && it != TUN_ADDR_V4 && !it.startsWith("127.") }
            .distinct()
            .joinToString(",")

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
            watchdogRunner.stop()
            unregisterRuntimeObservers()
            running = false
            stateText = "error"
            restPort = 0
            restSecret = ""
            controllerGroupName = ""
            mixedPort = 0
            mixedSecret = ""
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

        data class YamlHeaderMeta(
            val tunStack: String = DEFAULT_TUN_STACK,
            val protectCatLink: Boolean = true,
        )

        private val MIXED_PORT_LINE_RE = Regex("^mixed-port:\\s*['\"]?(\\d{1,5})['\"]?(?:\\s+#.*)?$")
        private val AUTH_INLINE_RE = Regex("catcloud:([^\\s'\",\\]]+)")
        private val TUN_STACK_COMMENT_RE = Regex("^#\\s*catcloud-tun-stack:\\s*([A-Za-z0-9_-]+)\\s*$", RegexOption.IGNORE_CASE)
        private val PROTECT_CATLINK_COMMENT_RE = Regex("^#\\s*catcloud-protect-catlink:\\s*(true|false)\\s*$", RegexOption.IGNORE_CASE)

        /**
         * Parse zero-AIDL header metadata comments emitted at the top of `runtime_config.yaml`.
         */
        internal fun extractYamlHeaderMeta(yamlText: String): YamlHeaderMeta {
            var stack = DEFAULT_TUN_STACK
            var protectCatLink = true
            var scannedLines = 0
            for (rawLine in yamlText.lineSequence()) {
                val trimmed = rawLine.trim()
                if (trimmed.isEmpty()) continue
                if (!trimmed.startsWith("#")) break
                scannedLines++
                if (scannedLines > 16) break
                TUN_STACK_COMMENT_RE.matchEntire(trimmed)?.let { m ->
                    stack = ConfigCompiler.normalizeTunStack(m.groupValues[1])
                }
                PROTECT_CATLINK_COMMENT_RE.matchEntire(trimmed)?.let { m ->
                    protectCatLink = !m.groupValues[1].equals("false", ignoreCase = true)
                }
            }
            return YamlHeaderMeta(tunStack = stack, protectCatLink = protectCatLink)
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
        ): String = buildString {
            appendLine("=== CatCloudVpnService Dump (Sanitized) ===")
            appendLine("version=$version")
            appendLine("running=$running state=$state uptimeSec=$uptimeSec")
            appendLine("tunMtu=$tunMtu tunStack=$tunStack routeMode=$routeMode perAppMode=$perAppMode($perAppPackagesCount) protectCatLinkDirect=$protectCatLinkDirect")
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
