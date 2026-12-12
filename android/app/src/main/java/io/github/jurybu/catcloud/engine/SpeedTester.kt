package io.github.jurybu.catcloud.engine

import io.github.jurybu.catcloud.data.NodeFingerprint
import io.github.jurybu.catcloud.data.ProxyNodeRecord
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import okhttp3.Call
import okhttp3.Callback
import okhttp3.ConnectionPool
import okhttp3.Credentials
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import okhttp3.ResponseBody
import okio.BufferedSink
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.ConnectException
import java.net.InetSocketAddress
import java.net.NoRouteToHostException
import java.net.Proxy
import java.net.Socket
import java.net.SocketTimeoutException
import java.net.URLEncoder
import java.net.UnknownHostException
import java.util.Collections
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlin.math.roundToInt

data class ThroughputResult(
    val nodeId: String,
    val latencyMs: Int?,
    val downMbps: Double?,
    val upMbps: Double?,
    val error: String? = null,
)

data class NodePurityResult(
    val nodeId: String,
    val windsurfUnlocked: Boolean?,
    val ipClean: Boolean?,
    val ipRiskLevel: String,
    val ipAsn: String?,
    val ipRiskFlags: String? = null,
    val detail: String = "",
    val error: String? = null,
)

data class WindsurfApiResponseSignals(
    val status: Int? = null,
    val viaHeader: String? = null,
    val hasAcceptPost: Boolean = false,
    val contentType: String? = null,
    val body: String? = null,
)

data class IpQuerySourceData(
    val countryCode: String? = null,
    val asn: String? = null,
    val isProxy: Boolean? = null,
    val isVpn: Boolean? = null,
    val isTor: Boolean? = null,
    val isDatacenter: Boolean? = null,
    val riskScore: Int? = null,
)

data class IpApiSourceData(
    val countryCode: String? = null,
    val asn: String? = null,
    val proxy: Boolean? = null,
    val hosting: Boolean? = null,
)

data class IpPuritySignals(
    val countryCode: String? = null,
    val ipClean: Boolean? = null,
    val ipRiskLevel: String = "unknown",
    val ipAsn: String? = null,
    val ipRiskFlags: String? = null,
    val riskScore: Int? = null,
    val sourcesUsed: List<String> = emptyList(),
)

/**
 * Multi-mode Android speed & purity tester aligned with desktop `probe/builtins.rs`:
 * 1. Default lightweight concurrent ping (`concurrency <= 6`, single controller probe with
 *    timeout / >600ms spike retry; bounded 3-sample median TCP probe for relays & offline checks).
 * 2. Optional serial multi-node throughput test (`concurrency = 1`, `<= 2 MiB` down / `<= 1 MiB` up,
 *    `512 KiB` slow-link early stop, pauses dual-origin watchdog while running).
 * 3. Optional serial Windsurf semantic unlock + dual-source exit IP purity test strictly through
 *    loopback `mixed-port` (`4000ms` budget, `32 KiB` response cap, never persists plaintext exit IP).
 */
class SpeedTester(
    private val httpClient: OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(3500, TimeUnit.MILLISECONDS)
        .readTimeout(10_000, TimeUnit.MILLISECONDS)
        .writeTimeout(10_000, TimeUnit.MILLISECONDS)
        .build(),
) {

    private val activeCall = AtomicReference<Call?>(null)
    private val inFlightCalls = Collections.synchronizedSet(HashSet<Call>())
    private val cancelled = AtomicBoolean(false)

    fun cancelActive() {
        cancelled.set(true)
        activeCall.getAndSet(null)?.cancel()
        val snapshot = synchronized(inFlightCalls) { inFlightCalls.toList() }
        snapshot.forEach { runCatching { it.cancel() } }
        inFlightCalls.clear()
    }

    private sealed class ControllerProbeOutcome {
        data class Delay(val ms: Int) : ControllerProbeOutcome()
        data object NotFound404 : ControllerProbeOutcome()
        data object TimeoutOrError : ControllerProbeOutcome()
    }

    /**
     * Lightweight latency test across nodes (max concurrency = 6, timeout = 3500ms).
     * Uses Mihomo local controller `/proxies/<name>/delay` (`unified-delay: true`) with a single
     * probe by default, retrying once only on timeout or >600ms spikes.
     *
     * When VPN is running and a pruned/unloaded node returns HTTP 404 from the controller,
     * invokes [onNodeNotInCore] and reports `null` instead of silently falling back to a direct
     * TCP connect RTT that would masquerade as an end-to-end 204 proxy delay.
     * Falls back to bounded multi-sample TCP connect RTT only when VPN is disconnected.
     */
    suspend fun testLatencies(
        nodes: List<ProxyNodeRecord>,
        restPort: Int,
        restSecret: String,
        onNodeDone: (nodeId: String, latencyMs: Int?) -> Unit,
        onNodeNotInCore: ((nodeId: String) -> Unit)? = null,
        compiledNameById: Map<String, String> = emptyMap(),
    ) = withContext(Dispatchers.IO) {
        cancelled.set(false)
        val sem = Semaphore(MAX_PING_CONCURRENCY)
        val vpnRunning = restPort in 1..65535 && restSecret.isNotBlank()
        coroutineScope {
            nodes.map { node ->
                async {
                    if (cancelled.get()) return@async
                    sem.withPermit {
                        if (cancelled.get()) return@withPermit
                        val delay = if (vpnRunning) {
                            val queryName = compiledNameById[node.id]?.trim()?.takeIf { it.isNotEmpty() }
                                ?: node.name
                            when (val outcome = probeViaControllerSmartDetailed(queryName, restPort, restSecret)) {
                                is ControllerProbeOutcome.Delay -> outcome.ms
                                is ControllerProbeOutcome.NotFound404 -> {
                                    onNodeNotInCore?.invoke(node.id)
                                    null
                                }
                                is ControllerProbeOutcome.TimeoutOrError -> null
                            }
                        } else {
                            probeTcpConnectRtt(node.server, node.port)
                        }
                        onNodeDone(node.id, delay)
                    }
                }
            }.awaitAll()
        }
    }

    /**
     * Query the currently active selection (`now`) of a Mihomo proxy group via loopback REST API.
     */
    suspend fun queryGroupCurrentSelection(
        restPort: Int,
        restSecret: String,
        groupName: String,
    ): String? = withContext(Dispatchers.IO) {
        if (restPort !in 1..65535 || restSecret.isBlank() || groupName.isBlank()) {
            return@withContext null
        }
        queryCurrentProxyNow(groupName, restPort, restSecret)
    }

    /**
     * Select a specific proxy inside a Mihomo `select` proxy group via loopback REST API.
     */
    suspend fun selectProxyInGroup(
        restPort: Int,
        restSecret: String,
        groupName: String,
        proxyName: String,
    ): Boolean = withContext(Dispatchers.IO) {
        if (restPort !in 1..65535 || restSecret.isBlank() || groupName.isBlank() || proxyName.isBlank()) {
            return@withContext false
        }
        runCatching {
            selectProxyViaController(groupName, proxyName, restPort, restSecret)
        }.getOrDefault(false)
    }

    /**
     * Probe domestic pre-acceleration relay latency.
     * When the VPN core is active, queries the sanitized compiled relay proxy name via Mihomo
     * controller (`/proxies/<sanitizedName>/delay`) first so relay names containing `/` or `#`
     * match compiled YAML 1:1; falls back to bounded TCP handshake RTT when disconnected or 404.
     */
    suspend fun testRelayLatencyMs(
        relayName: String,
        host: String,
        port: Int,
        restPort: Int = 0,
        restSecret: String = "",
        probeUrl: String = ConfigCompiler.DEFAULT_DOMESTIC_204_PRIMARY,
        timeoutMs: Int = PING_TIMEOUT_MS,
    ): Int? = withContext(Dispatchers.IO) {
        if (restPort in 1..65535 && restSecret.isNotBlank() && relayName.isNotBlank()) {
            val sanitizedName = ConfigCompiler.sanitizeCompiledRelayProxyName(relayName)
            if (sanitizedName.isNotEmpty()) {
                when (val outcome = probeViaControllerDetailed(sanitizedName, restPort, restSecret, probeUrl, timeoutMs)) {
                    is ControllerProbeOutcome.Delay -> return@withContext outcome.ms
                    is ControllerProbeOutcome.NotFound404 -> {
                        // Relay not compiled into active core (e.g. pre-accel toggled off): probe TCP handshake instead
                        return@withContext probeTcpConnectRtt(host, port, timeoutMs)
                    }
                    is ControllerProbeOutcome.TimeoutOrError -> return@withContext null
                }
            }
        }
        probeTcpConnectRtt(host, port, timeoutMs)
    }

    /**
     * Bounded multi-sample TCP handshake latency probe for domestic pre-acceleration relays
     * (up to 3 samples, median/min selection, early-stop on deterministic refusal/DNS failure).
     */
    suspend fun testRelayTcpLatencyMs(
        host: String,
        port: Int,
        timeoutMs: Int = PING_TIMEOUT_MS,
    ): Int? = withContext(Dispatchers.IO) {
        probeTcpConnectRtt(host, port, timeoutMs)
    }

    /**
     * Alias matching the frozen cross-module contract for serial multi-node throughput testing.
     */
    suspend fun runSerialThroughputTest(
        nodes: List<ProxyNodeRecord>,
        restPort: Int,
        restSecret: String,
        targetGroupName: String,
        usePreAccel: Boolean,
        onPauseWatchdog: suspend (paused: Boolean) -> Unit,
        onProgress: (index: Int, total: Int, node: ProxyNodeRecord) -> Unit,
        onNodeResult: (ThroughputResult) -> Unit,
        mixedPort: Int = 0,
        mixedSecret: String = "",
        restoreNodeName: String? = null,
        restorePreAccelTarget: String? = null,
    ) = testThroughputSerial(
        nodes = nodes,
        restPort = restPort,
        restSecret = restSecret,
        targetGroupName = targetGroupName,
        usePreAccel = usePreAccel,
        onPauseWatchdog = onPauseWatchdog,
        onProgress = onProgress,
        onNodeResult = onNodeResult,
        mixedPort = mixedPort,
        mixedSecret = mixedSecret,
        restoreNodeName = restoreNodeName,
        restorePreAccelTarget = restorePreAccelTarget,
    )

    /**
     * Serial multi-node real download/upload throughput test routed strictly through the Mihomo
     * loopback `mixed-port` HTTP proxy (never falsely measuring direct ISP speed).
     */
    suspend fun testThroughputSerial(
        nodes: List<ProxyNodeRecord>,
        restPort: Int,
        restSecret: String,
        targetGroupName: String,
        usePreAccel: Boolean,
        onPauseWatchdog: suspend (paused: Boolean) -> Unit,
        onProgress: (index: Int, total: Int, node: ProxyNodeRecord) -> Unit,
        onNodeResult: (ThroughputResult) -> Unit,
        mixedPort: Int = 0,
        mixedSecret: String = "",
        restoreNodeName: String? = null,
        restorePreAccelTarget: String? = null,
    ) = withContext(Dispatchers.IO) {
        cancelled.set(false)
        if (mixedPort !in 1..65535) {
            val errMsg = "未启用本地回环测速代理端口（mixedPort=$mixedPort），已拒绝直连假测"
            for ((idx, node) in nodes.withIndex()) {
                if (cancelled.get()) break
                onProgress(idx, nodes.size, node)
                onNodeResult(
                    ThroughputResult(
                        nodeId = node.id,
                        latencyMs = null,
                        downMbps = null,
                        upMbps = null,
                        error = errMsg,
                    )
                )
            }
            return@withContext
        }

        val tunnelPool = ConnectionPool(2, 15, TimeUnit.SECONDS)
        val tunnelClient = buildTunnelClient(tunnelPool, mixedPort, mixedSecret)

        val canUseController = restPort in 1..65535 && restSecret.isNotBlank()
        val effectiveRestoreNode = restoreNodeName?.trim()?.takeIf { it.isNotEmpty() }
            ?: if (canUseController && targetGroupName.isNotBlank()) {
                queryCurrentProxyNow(targetGroupName, restPort, restSecret)
            } else {
                null
            }
        val effectiveRestorePreAccel = restorePreAccelTarget?.trim()?.takeIf { it.isNotEmpty() }
            ?: if (canUseController && !usePreAccel) {
                queryCurrentProxyNow(ConfigCompiler.PREACCEL_SELECT_GROUP, restPort, restSecret)
            } else {
                null
            }

        onPauseWatchdog(true)
        try {
            val total = nodes.size
            for ((idx, node) in nodes.withIndex()) {
                if (cancelled.get()) break
                onProgress(idx, total, node)

                if (canUseController && targetGroupName.isNotBlank()) {
                    val switched = runCatching {
                        selectProxyViaController(targetGroupName, node.name, restPort, restSecret)
                    }.getOrDefault(false)
                    if (!switched) {
                        onNodeResult(
                            ThroughputResult(
                                nodeId = node.id,
                                latencyMs = null,
                                downMbps = null,
                                upMbps = null,
                                error = "无法在代理组「$targetGroupName」中切换到节点「${node.name}」",
                            )
                        )
                        continue
                    }
                    if (!usePreAccel) {
                        runCatching {
                            selectProxyViaController(ConfigCompiler.PREACCEL_SELECT_GROUP, "DIRECT", restPort, restSecret)
                        }
                    }
                }

                // Evict pooled Keep-Alive connections so each node opens a fresh tunnel through Mihomo
                tunnelPool.evictAll()

                val latency = measureHotTunnelRttMs(tunnelClient)
                    ?: if (canUseController) probeViaController(node.name, restPort, restSecret) else null

                if (cancelled.get()) break
                var nodeError: String? = null
                val downMbps = runCatching { measureDownloadMbps(tunnelClient) }.getOrElse { err ->
                    nodeError = err.message ?: "下载测速失败"
                    null
                }
                if (cancelled.get()) break
                val upMbps = runCatching { measureUploadMbps(tunnelClient) }.getOrElse { err ->
                    if (nodeError == null) nodeError = err.message ?: "上传测速失败"
                    null
                }

                onNodeResult(
                    ThroughputResult(
                        nodeId = node.id,
                        latencyMs = latency,
                        downMbps = downMbps,
                        upMbps = upMbps,
                        error = if (downMbps == null && upMbps == null) nodeError else null,
                    )
                )
            }
        } catch (ce: CancellationException) {
            cancelActive()
            throw ce
        } finally {
            cancelActive()
            tunnelPool.evictAll()
            withContext(NonCancellable) {
                if (canUseController) {
                    if (!effectiveRestorePreAccel.isNullOrBlank()) {
                        runCatching {
                            selectProxyViaController(
                                ConfigCompiler.PREACCEL_SELECT_GROUP,
                                effectiveRestorePreAccel,
                                restPort,
                                restSecret,
                            )
                        }
                    }
                    if (targetGroupName.isNotBlank() && !effectiveRestoreNode.isNullOrBlank()) {
                        runCatching {
                            selectProxyViaController(
                                targetGroupName,
                                effectiveRestoreNode,
                                restPort,
                                restSecret,
                            )
                        }
                    }
                }
                runCatching { onPauseWatchdog(false) }
            }
        }
    }

    /**
     * Serial Windsurf ConnectRPC semantic unlock + dual-source exit IP purity probe
     * routed strictly through loopback `mixed-port`.
     */
    suspend fun runSerialPurityTest(
        nodes: List<ProxyNodeRecord>,
        restPort: Int,
        restSecret: String,
        targetGroupName: String,
        onPauseWatchdog: suspend (paused: Boolean) -> Unit,
        onProgress: (index: Int, total: Int, node: ProxyNodeRecord) -> Unit,
        onNodeResult: (NodePurityResult) -> Unit,
        mixedPort: Int = 0,
        mixedSecret: String = "",
        restoreNodeName: String? = null,
    ) = withContext(Dispatchers.IO) {
        cancelled.set(false)
        if (mixedPort !in 1..65535) {
            val errMsg = "未启用本地回环测速代理端口（mixedPort=$mixedPort），已拒绝直连假测"
            for ((idx, node) in nodes.withIndex()) {
                if (cancelled.get()) break
                onProgress(idx, nodes.size, node)
                onNodeResult(
                    NodePurityResult(
                        nodeId = node.id,
                        windsurfUnlocked = null,
                        ipClean = null,
                        ipRiskLevel = "unknown",
                        ipAsn = null,
                        error = errMsg,
                    )
                )
            }
            return@withContext
        }

        val tunnelPool = ConnectionPool(4, 15, TimeUnit.SECONDS)
        val baseTunnel = buildTunnelClient(tunnelPool, mixedPort, mixedSecret)
        val wsfClient = baseTunnel.newBuilder()
            .connectTimeout(3200, TimeUnit.MILLISECONDS)
            .readTimeout(3500, TimeUnit.MILLISECONDS)
            .writeTimeout(3200, TimeUnit.MILLISECONDS)
            .callTimeout(3800, TimeUnit.MILLISECONDS)
            .build()
        val ipQueryClient = baseTunnel.newBuilder()
            .connectTimeout(2800, TimeUnit.MILLISECONDS)
            .readTimeout(3000, TimeUnit.MILLISECONDS)
            .callTimeout(3400, TimeUnit.MILLISECONDS)
            .build()
        val ipApiClient = baseTunnel.newBuilder()
            .connectTimeout(2200, TimeUnit.MILLISECONDS)
            .readTimeout(2400, TimeUnit.MILLISECONDS)
            .callTimeout(2800, TimeUnit.MILLISECONDS)
            .build()

        val canUseController = restPort in 1..65535 && restSecret.isNotBlank()
        val effectiveRestoreNode = restoreNodeName?.trim()?.takeIf { it.isNotEmpty() }
            ?: if (canUseController && targetGroupName.isNotBlank()) {
                queryCurrentProxyNow(targetGroupName, restPort, restSecret)
            } else {
                null
            }

        onPauseWatchdog(true)
        try {
            val total = nodes.size
            for ((idx, node) in nodes.withIndex()) {
                if (cancelled.get()) break
                onProgress(idx, total, node)

                if (canUseController && targetGroupName.isNotBlank()) {
                    val switched = runCatching {
                        selectProxyViaController(targetGroupName, node.name, restPort, restSecret)
                    }.getOrDefault(false)
                    if (!switched) {
                        onNodeResult(
                            NodePurityResult(
                                nodeId = node.id,
                                windsurfUnlocked = null,
                                ipClean = null,
                                ipRiskLevel = "unknown",
                                ipAsn = null,
                                error = "无法在代理组「$targetGroupName」中切换到节点「${node.name}」",
                            )
                        )
                        continue
                    }
                }

                tunnelPool.evictAll()
                val res = probeSingleNodePurity(
                    nodeId = node.id,
                    wsfClient = wsfClient,
                    ipQueryClient = ipQueryClient,
                    ipApiClient = ipApiClient,
                )
                if (cancelled.get()) break
                onNodeResult(res)
            }
        } catch (ce: CancellationException) {
            cancelActive()
            throw ce
        } finally {
            cancelActive()
            tunnelPool.evictAll()
            withContext(NonCancellable) {
                if (canUseController && targetGroupName.isNotBlank() && !effectiveRestoreNode.isNullOrBlank()) {
                    runCatching {
                        selectProxyViaController(
                            targetGroupName,
                            effectiveRestoreNode,
                            restPort,
                            restSecret,
                        )
                    }
                }
                runCatching { onPauseWatchdog(false) }
            }
        }
    }

    private suspend fun probeSingleNodePurity(
        nodeId: String,
        wsfClient: OkHttpClient,
        ipQueryClient: OkHttpClient,
        ipApiClient: OkHttpClient,
    ): NodePurityResult {
        val nodeCalls = Collections.synchronizedList(ArrayList<Call>(3))
        suspend fun <T> executeTrackedAsync(
            client: OkHttpClient,
            request: Request,
            block: (Response) -> T,
        ): T = suspendCancellableCoroutine { cont ->
            val call = client.newCall(request)
            nodeCalls.add(call)
            inFlightCalls.add(call)
            cont.invokeOnCancellation {
                runCatching { call.cancel() }
                inFlightCalls.remove(call)
            }
            call.enqueue(object : Callback {
                override fun onFailure(call: Call, e: IOException) {
                    inFlightCalls.remove(call)
                    if (cont.isActive) {
                        cont.resumeWithException(e)
                    }
                }

                override fun onResponse(call: Call, response: Response) {
                    try {
                        val value = response.use(block)
                        if (cont.isActive) {
                            cont.resume(value)
                        }
                    } catch (err: Throwable) {
                        if (cont.isActive) {
                            cont.resumeWithException(err)
                        }
                    } finally {
                        inFlightCalls.remove(call)
                    }
                }
            })
        }

        val outcome = try {
            withTimeoutOrNull(PURITY_TOTAL_BUDGET_MS) {
                coroutineScope {
                    val wsfDeferred = async(Dispatchers.IO) {
                        runCatching {
                            val req = Request.Builder()
                                .url(WINDSURF_API_CHAT_URL)
                                .post("{}".toRequestBody("application/json".toMediaType()))
                                .header("Connection", "close")
                                .build()
                            executeTrackedAsync(wsfClient, req) { resp ->
                                val status = resp.code
                                val via = resp.header("Via")
                                val hasAcceptPost =
                                    resp.headers("Accept-Post").isNotEmpty() || resp.header("Accept-Post") != null
                                val ct = resp.header("Content-Type")
                                val body = readBoundedString(resp.body, MAX_PURITY_BODY_BYTES)
                                WindsurfApiResponseSignals(
                                    status = status,
                                    viaHeader = via,
                                    hasAcceptPost = hasAcceptPost,
                                    contentType = ct,
                                    body = body,
                                )
                            }
                        }.getOrDefault(WindsurfApiResponseSignals())
                    }
                    val ipqDeferred = async(Dispatchers.IO) {
                        runCatching {
                            val req = Request.Builder()
                                .url(IPQUERY_JSON_URL)
                                .header("Connection", "close")
                                .get()
                                .build()
                            executeTrackedAsync(ipQueryClient, req) { resp ->
                                val body = readBoundedString(resp.body, MAX_PURITY_BODY_BYTES)
                                parseIpQueryJson(resp.code, body)
                            }
                        }.getOrNull()
                    }
                    val ipapiDeferred = async(Dispatchers.IO) {
                        runCatching {
                            val req = Request.Builder()
                                .url(IPAPI_JSON_URL)
                                .header("Connection", "close")
                                .get()
                                .build()
                            executeTrackedAsync(ipApiClient, req) { resp ->
                                val body = readBoundedString(resp.body, MAX_PURITY_BODY_BYTES)
                                parseIpApiJson(resp.code, body)
                            }
                        }.getOrNull()
                    }

                    val wsfSignals = wsfDeferred.await()
                    val ipSignals = mergeIpPuritySignals(ipqDeferred.await(), ipapiDeferred.await())
                    val (unlocked, detail) = evaluateWindsurfSemanticUnlock(wsfSignals, ipSignals)
                    NodePurityResult(
                        nodeId = nodeId,
                        windsurfUnlocked = unlocked,
                        ipClean = ipSignals.ipClean,
                        ipRiskLevel = ipSignals.ipRiskLevel.ifBlank { "unknown" },
                        ipAsn = ipSignals.ipAsn,
                        ipRiskFlags = ipSignals.ipRiskFlags,
                        detail = detail,
                    )
                }
            }
        } finally {
            val snapshot = synchronized(nodeCalls) { nodeCalls.toList() }
            snapshot.forEach { c ->
                runCatching { c.cancel() }
                inFlightCalls.remove(c)
            }
        }

        return outcome ?: NodePurityResult(
            nodeId = nodeId,
            windsurfUnlocked = false,
            ipClean = null,
            ipRiskLevel = "unknown",
            ipAsn = null,
            detail = "purity_probe_timeout_4000ms",
            error = "探测超时 (4s)",
        )
    }

    private fun buildTunnelClient(
        pool: ConnectionPool,
        mixedPort: Int,
        mixedSecret: String,
    ): OkHttpClient {
        val builder = httpClient.newBuilder()
            .connectionPool(pool)
            .proxy(Proxy(Proxy.Type.HTTP, InetSocketAddress("127.0.0.1", mixedPort)))
        if (mixedSecret.isNotBlank()) {
            val basicCred = Credentials.basic("catcloud", mixedSecret)
            builder.proxyAuthenticator { _, response ->
                if (response.request.header("Proxy-Authorization") != null) {
                    null
                } else {
                    response.request.newBuilder()
                        .header("Proxy-Authorization", basicCred)
                        .build()
                }
            }
        }
        return builder.build()
    }

    private fun measureHotTunnelRttMs(tunnelClient: OkHttpClient): Int? {
        val probeClient = tunnelClient.newBuilder()
            .connectTimeout(3000, TimeUnit.MILLISECONDS)
            .readTimeout(3500, TimeUnit.MILLISECONDS)
            .build()

        fun singleAttempt(): Int? {
            if (cancelled.get()) return null
            val req = Request.Builder()
                .url(LATENCY_PROBE_URL)
                .get()
                .build()
            val call = probeClient.newCall(req)
            activeCall.set(call)
            val startNs = System.nanoTime()
            return try {
                call.execute().use { resp ->
                    val elapsedMs = ((System.nanoTime() - startNs) / 1_000_000L).toInt().coerceAtLeast(1)
                    // Drain small body so Keep-Alive connection is reused cleanly
                    runCatching { readBoundedString(resp.body, 4 * 1024) }
                    if (resp.code == 204 || resp.code in 200..299) elapsedMs else null
                }
            } catch (_: Throwable) {
                null
            } finally {
                activeCall.compareAndSet(call, null)
            }
        }

        // 1 warmup + 2 hot Keep-Alive RTT samples (matching desktop L0 warmup semantics)
        val warmupMs = singleAttempt()
        if (cancelled.get()) return warmupMs
        val hotSamples = ArrayList<Int>(2)
        repeat(2) {
            if (!cancelled.get()) {
                singleAttempt()?.let { hotSamples.add(it) }
            }
        }
        return when {
            hotSamples.isNotEmpty() -> (hotSamples.sum().toDouble() / hotSamples.size).roundToInt().coerceAtLeast(1)
            warmupMs != null -> warmupMs
            else -> null
        }
    }

    private fun queryCurrentProxyNow(groupName: String, restPort: Int, restSecret: String): String? {
        val encGroup = URLEncoder.encode(groupName, "UTF-8").replace("+", "%20")
        val req = Request.Builder()
            .url("http://127.0.0.1:$restPort/proxies/$encGroup")
            .header("Authorization", "Bearer $restSecret")
            .get()
            .build()
        return runCatching {
            httpClient.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return@use null
                JSONObject(resp.body?.string().orEmpty())
                    .optString("now", "")
                    .trim()
                    .takeIf { it.isNotEmpty() }
            }
        }.getOrNull()
    }

    private fun probeViaControllerSmartDetailed(
        proxyName: String,
        restPort: Int,
        restSecret: String,
        probeUrl: String = LATENCY_PROBE_URL,
        timeoutMs: Int = PING_TIMEOUT_MS,
    ): ControllerProbeOutcome {
        val first = probeViaControllerDetailed(proxyName, restPort, restSecret, probeUrl, timeoutMs)
        if (cancelled.get() || first is ControllerProbeOutcome.NotFound404) return first
        // Default single probe; only retry once on timeout/error or spike (>600ms) and keep the smaller RTT
        if (first is ControllerProbeOutcome.TimeoutOrError ||
            (first is ControllerProbeOutcome.Delay && first.ms > LATENCY_SPIKE_RETRY_MS)
        ) {
            val second = probeViaControllerDetailed(proxyName, restPort, restSecret, probeUrl, timeoutMs)
            return when {
                first is ControllerProbeOutcome.Delay && second is ControllerProbeOutcome.Delay ->
                    ControllerProbeOutcome.Delay(minOf(first.ms, second.ms))
                second is ControllerProbeOutcome.Delay -> second
                second is ControllerProbeOutcome.NotFound404 -> second
                else -> first
            }
        }
        return first
    }

    private fun probeViaController(
        proxyName: String,
        restPort: Int,
        restSecret: String,
        probeUrl: String = LATENCY_PROBE_URL,
        timeoutMs: Int = PING_TIMEOUT_MS,
    ): Int? = (probeViaControllerDetailed(proxyName, restPort, restSecret, probeUrl, timeoutMs) as? ControllerProbeOutcome.Delay)?.ms

    private fun probeViaControllerDetailed(
        proxyName: String,
        restPort: Int,
        restSecret: String,
        probeUrl: String = LATENCY_PROBE_URL,
        timeoutMs: Int = PING_TIMEOUT_MS,
    ): ControllerProbeOutcome {
        val encName = URLEncoder.encode(proxyName, "UTF-8").replace("+", "%20")
        val encUrl = URLEncoder.encode(probeUrl, "UTF-8")
        val req = Request.Builder()
            .url("http://127.0.0.1:$restPort/proxies/$encName/delay?url=$encUrl&timeout=$timeoutMs")
            .header("Authorization", "Bearer $restSecret")
            .get()
            .build()
        return runCatching {
            httpClient.newCall(req).execute().use { resp ->
                if (resp.code == 404) return@use ControllerProbeOutcome.NotFound404
                if (!resp.isSuccessful) return@use ControllerProbeOutcome.TimeoutOrError
                val body = resp.body?.string().orEmpty()
                val delay = JSONObject(body).optInt("delay", -1)
                if (delay > 0) ControllerProbeOutcome.Delay(delay) else ControllerProbeOutcome.TimeoutOrError
            }
        }.getOrDefault(ControllerProbeOutcome.TimeoutOrError)
    }

    private fun selectProxyViaController(groupName: String, proxyName: String, restPort: Int, restSecret: String): Boolean {
        val encGroup = URLEncoder.encode(groupName, "UTF-8").replace("+", "%20")
        val payload = JSONObject().put("name", proxyName).toString()
        val req = Request.Builder()
            .url("http://127.0.0.1:$restPort/proxies/$encGroup")
            .header("Authorization", "Bearer $restSecret")
            .put(payload.toRequestBody("application/json; charset=utf-8".toMediaType()))
            .build()
        return httpClient.newCall(req).execute().use { resp -> resp.isSuccessful }
    }

    private fun probeTcpConnectRtt(host: String, port: Int, timeoutMs: Int = PING_TIMEOUT_MS): Int? {
        if (host.isBlank() || port !in 1..65535) return null
        val perAttemptTimeout = minOf(timeoutMs.coerceIn(200, 30_000), RELAY_TCP_SINGLE_TIMEOUT_MS)
        val deadlineNs = System.nanoTime() + RELAY_TCP_TOTAL_BUDGET_MS * 1_000_000L
        val samples = ArrayList<Int>(3)
        var consecutiveTimeouts = 0

        for (attempt in 0 until 3) {
            if (cancelled.get()) break
            val remainingMs = ((deadlineNs - System.nanoTime()) / 1_000_000L).toInt()
            if (remainingMs < 200) break
            val attemptTimeout = minOf(perAttemptTimeout, remainingMs)

            val startNs = System.nanoTime()
            try {
                Socket().use { sock ->
                    sock.connect(InetSocketAddress(host, port), attemptTimeout)
                }
                val rttMs = ((System.nanoTime() - startNs) / 1_000_000L).toInt().coerceAtLeast(1)
                samples.add(rttMs)
                consecutiveTimeouts = 0
            } catch (err: Throwable) {
                if (err is ConnectException || err is UnknownHostException || err is NoRouteToHostException) {
                    // Deterministic failure: fast-fail without wasting extra rounds
                    if (attempt == 0) break
                } else if (err is SocketTimeoutException) {
                    consecutiveTimeouts++
                    if (consecutiveTimeouts >= 2) break
                } else if (attempt == 0 && samples.isEmpty()) {
                    break
                }
            }

            if (attempt < 2 && !cancelled.get()) {
                val leftMs = (deadlineNs - System.nanoTime()) / 1_000_000L
                if (leftMs > 120L) {
                    runCatching { Thread.sleep(40L) }
                }
            }
        }
        return selectStableRttMs(samples)
    }

    private fun measureDownloadMbps(client: OkHttpClient): Double? {
        val req = Request.Builder()
            .url("$DOWNLOAD_TEST_URL?bytes=$MAX_DOWNLOAD_BYTES")
            .header("Connection", "close")
            .get()
            .build()
        val call = client.newCall(req)
        activeCall.set(call)
        try {
            call.execute().use { resp ->
                if (!resp.isSuccessful) return null
                val stream = resp.body?.byteStream() ?: return null
                val buf = ByteArray(16 * 1024)
                var totalBytes = 0L
                val startNs = System.nanoTime()
                while (!cancelled.get()) {
                    val n = stream.read(buf)
                    if (n < 0) break
                    totalBytes += n
                    val elapsedMs = (System.nanoTime() - startNs) / 1_000_000L
                    if (totalBytes >= MAX_DOWNLOAD_BYTES) break
                    if (totalBytes >= EARLY_STOP_BYTES && elapsedMs >= EARLY_STOP_MS) break
                }
                val elapsedSec = ((System.nanoTime() - startNs) / 1_000_000_000.0).coerceAtLeast(0.05)
                if (totalBytes < 16 * 1024) return null
                return (totalBytes * 8.0) / (elapsedSec * 1_000_000.0)
            }
        } finally {
            activeCall.compareAndSet(call, null)
        }
    }

    private fun measureUploadMbps(client: OkHttpClient): Double? {
        var startNs = System.nanoTime()
        var sentBytes = 0L
        val body = object : RequestBody() {
            override fun contentType() = "application/octet-stream".toMediaType()
            // Chunked transfer encoding prevents ProtocolException when slow-link early stop triggers
            override fun contentLength(): Long = -1L
            override fun writeTo(sink: BufferedSink) {
                startNs = System.nanoTime()
                val chunk = ByteArray(16 * 1024)
                var remaining = MAX_UPLOAD_BYTES
                while (remaining > 0 && !cancelled.get()) {
                    val toWrite = minOf(chunk.size, remaining)
                    sink.write(chunk, 0, toWrite)
                    sink.flush()
                    sentBytes += toWrite
                    remaining -= toWrite
                    val elapsedMs = (System.nanoTime() - startNs) / 1_000_000L
                    if (sentBytes >= EARLY_STOP_BYTES && elapsedMs >= EARLY_STOP_MS) break
                }
            }
        }
        val req = Request.Builder()
            .url(UPLOAD_TEST_URL)
            .header("Connection", "close")
            .post(body)
            .build()
        val call = client.newCall(req)
        activeCall.set(call)
        try {
            call.execute().use { resp ->
                if (!resp.isSuccessful) return null
                val elapsedSec = ((System.nanoTime() - startNs) / 1_000_000_000.0).coerceAtLeast(0.05)
                if (sentBytes < 16 * 1024) return null
                return (sentBytes * 8.0) / (elapsedSec * 1_000_000.0)
            }
        } finally {
            activeCall.compareAndSet(call, null)
        }
    }

    companion object {
        const val MAX_PING_CONCURRENCY = 6
        const val PING_TIMEOUT_MS = 3500
        const val LATENCY_SPIKE_RETRY_MS = 600
        const val RELAY_TCP_SINGLE_TIMEOUT_MS = 1800
        const val RELAY_TCP_TOTAL_BUDGET_MS = 4200L
        const val PURITY_TOTAL_BUDGET_MS = 4000L
        const val MAX_PURITY_BODY_BYTES = 32 * 1024

        const val MAX_DOWNLOAD_BYTES = 2 * 1024 * 1024 // 2 MiB
        const val MAX_UPLOAD_BYTES = 1 * 1024 * 1024 // 1 MiB
        const val EARLY_STOP_BYTES = 512 * 1024 // 512 KiB slow-link early stop
        const val EARLY_STOP_MS = 3500L
        const val LATENCY_PROBE_URL = "https://cp.cloudflare.com/generate_204"
        const val DOWNLOAD_TEST_URL = "https://speed.cloudflare.com/__down"
        const val UPLOAD_TEST_URL = "https://speed.cloudflare.com/__up"

        const val WINDSURF_API_CHAT_URL =
            "https://server.codeium.com/exa.api_server_pb.ApiServerService/GetChatMessage"
        const val IPQUERY_JSON_URL = "https://api.ipquery.io/?format=json"
        const val IPAPI_JSON_URL =
            "http://ip-api.com/json/?fields=status,countryCode,isp,org,as,mobile,proxy,hosting"

        private val AI_TRACE_BLOCKED_COUNTRIES = setOf(
            "CN", "HK", "MO", "RU", "BY", "KP", "IR", "SY", "CU",
        )

        private val WINDSURF_BLOCK_MARKERS = listOf(
            "just a moment",
            "attention required",
            "cf-challenge",
            "challenge-platform",
            "enable javascript and cookies",
            "sorry, you have been blocked",
            "not available in your country",
            "not available in your region",
            "unsupported_country",
            "unsupported_region",
            "access denied",
        )

        /**
         * Robust RTT sample aggregator:
         * - 3+ samples -> median `sorted[size / 2]`
         * - 2 samples -> smaller value `sorted[0]` (avoids cold first-packet jitter)
         * - 1 sample -> `sorted[0]`, 0 samples -> `null`
         */
        fun selectStableRttMs(samples: List<Int>): Int? {
            val valid = samples.filter { it > 0 }.sorted()
            return when {
                valid.isEmpty() -> null
                valid.size == 1 -> valid[0]
                valid.size == 2 -> valid[0]
                else -> valid[valid.size / 2]
            }
        }

        internal fun readBoundedString(body: ResponseBody?, maxBytes: Int = MAX_PURITY_BODY_BYTES): String {
            if (body == null || maxBytes <= 0) return ""
            val stream = body.byteStream()
            val out = ByteArrayOutputStream(minOf(maxBytes, 4096))
            val buf = ByteArray(4096)
            var remaining = maxBytes
            while (remaining > 0) {
                val n = stream.read(buf, 0, minOf(buf.size, remaining))
                if (n <= 0) break
                out.write(buf, 0, n)
                remaining -= n
            }
            return out.toByteArray().toString(Charsets.UTF_8)
        }

        private fun normalizeCountryCode(raw: String?): String? {
            val trimmed = raw?.trim() ?: return null
            return if (trimmed.length == 2 && trimmed.all { it in 'A'..'Z' || it in 'a'..'z' }) {
                trimmed.uppercase()
            } else {
                null
            }
        }

        private fun isAiTraceCountryBlocked(code: String): Boolean =
            code.uppercase() in AI_TRACE_BLOCKED_COUNTRIES

        private fun optNullableBoolean(obj: JSONObject, key: String): Boolean? {
            if (!obj.has(key) || obj.isNull(key)) return null
            return obj.opt(key) as? Boolean
        }

        private fun optNullableNonNegInt(obj: JSONObject, key: String): Int? {
            if (!obj.has(key) || obj.isNull(key)) return null
            val v = obj.opt(key)
            return when (v) {
                is Int -> v.takeIf { it >= 0 }
                is Long -> if (v in 0L..Int.MAX_VALUE.toLong()) v.toInt() else null
                is Number -> {
                    val d = v.toDouble()
                    if (d.isFinite() && d >= 0.0 && d <= Int.MAX_VALUE.toDouble()) d.roundToInt() else null
                }
                else -> null
            }
        }

        private fun optNullableNonBlankString(obj: JSONObject?, key: String): String? {
            if (obj == null || !obj.has(key) || obj.isNull(key)) return null
            val v = obj.opt(key) as? String ?: return null
            return v.trim().takeIf { it.isNotEmpty() }
        }

        /**
         * Sanitize ASN / organization labels by stripping control characters and dropping any
         * embedded IPv4/IPv6 address tokens (pure lexical check, never triggers DNS).
         */
        fun sanitizeAsnText(raw: String): String? {
            val noCtrl = buildString(raw.length) {
                for (ch in raw) {
                    when {
                        ch == '\n' || ch == '\r' || ch == '\t' -> append(' ')
                        !ch.isISOControl() -> append(ch)
                    }
                }
            }
            val tokens = noCtrl.trim().split(Regex("\\s+")).filter { it.isNotEmpty() }
            val kept = ArrayList<String>(tokens.size)
            for (tok in tokens) {
                val noWrap = tok.trim('[', ']', '(', ')', ',', ';')
                val noColon = noWrap.trim(':')
                if (
                    NodeFingerprint.isLiteralIpv6(noWrap) ||
                    NodeFingerprint.isLiteralIpv4(noColon) ||
                    NodeFingerprint.isLiteralIpv6(noColon)
                ) {
                    continue
                }
                kept.add(tok)
            }
            return kept.joinToString(" ").takeIf { it.isNotEmpty() }
        }

        private fun startsWithAsciiAs(s: String): Boolean =
            s.length >= 2 && (s[0] == 'a' || s[0] == 'A') && (s[1] == 's' || s[1] == 'S')

        private fun normalizeAsnPrefix(raw: String): String {
            val spaceIdx = raw.indexOf(' ')
            val first = if (spaceIdx >= 0) raw.substring(0, spaceIdx) else raw
            val rest = if (spaceIdx >= 0) raw.substring(spaceIdx + 1).trim() else ""

            var stripped = first
            while (startsWithAsciiAs(stripped)) {
                val tail = stripped.substring(2)
                if (tail.isNotEmpty() && (tail.all { it in '0'..'9' } || startsWithAsciiAs(tail))) {
                    stripped = tail
                } else {
                    break
                }
            }
            val normFirst = if (stripped.isNotEmpty() && stripped.all { it in '0'..'9' }) {
                "AS$stripped"
            } else {
                first
            }
            return if (rest.isEmpty()) normFirst else "$normFirst $rest"
        }

        private fun formatAsnLabel(asnRaw: String?, orgRaw: String?): String? {
            val asnClean = asnRaw?.let { sanitizeAsnText(it) }?.let { normalizeAsnPrefix(it) }
            val orgClean = orgRaw?.let { sanitizeAsnText(it) }
            return when {
                asnClean != null && orgClean != null -> {
                    val asnLower = asnClean.lowercase()
                    val orgLower = orgClean.lowercase()
                    when {
                        asnLower.contains(orgLower) -> asnClean
                        orgLower.startsWith(asnLower) -> normalizeAsnPrefix(orgClean)
                        else -> "$asnClean $orgClean"
                    }
                }
                asnClean != null -> asnClean
                orgClean != null -> orgClean
                else -> null
            }
        }

        /**
         * Parse `api.ipquery.io` JSON response. Intentionally ignores `"ip"` so plaintext exit IPs
         * are never parsed, persisted, or logged. Rejects empty/degraded `risk: {}` objects.
         */
        fun parseIpQueryJson(status: Int, body: String): IpQuerySourceData? {
            if (status != 200) return null
            val root = runCatching { JSONObject(body.trim()) }.getOrNull() ?: return null
            val risk = root.optJSONObject("risk") ?: return null

            val isProxy = optNullableBoolean(risk, "is_proxy")
            val isVpn = optNullableBoolean(risk, "is_vpn")
            val isTor = optNullableBoolean(risk, "is_tor")
            val isDatacenter = optNullableBoolean(risk, "is_datacenter")
            val riskScore = optNullableNonNegInt(risk, "risk_score")

            if (isProxy == null && isVpn == null && isTor == null && isDatacenter == null && riskScore == null) {
                return null
            }

            val location = root.optJSONObject("location")
            val countryCode = normalizeCountryCode(optNullableNonBlankString(location, "country_code"))
            val ispObj = root.optJSONObject("isp")
            val asnRaw = optNullableNonBlankString(ispObj, "asn")
            val orgRaw = optNullableNonBlankString(ispObj, "org") ?: optNullableNonBlankString(ispObj, "isp")

            return IpQuerySourceData(
                countryCode = countryCode,
                asn = formatAsnLabel(asnRaw, orgRaw),
                isProxy = isProxy,
                isVpn = isVpn,
                isTor = isTor,
                isDatacenter = isDatacenter,
                riskScore = riskScore,
            )
        }

        /**
         * Parse `ip-api.com` JSON response. Rejects non-success status or missing `proxy`/`hosting` fields.
         */
        fun parseIpApiJson(status: Int, body: String): IpApiSourceData? {
            if (status != 200) return null
            val root = runCatching { JSONObject(body.trim()) }.getOrNull() ?: return null
            val statusStr = optNullableNonBlankString(root, "status") ?: return null
            if (!statusStr.equals("success", ignoreCase = true)) return null

            val proxy = optNullableBoolean(root, "proxy")
            val hosting = optNullableBoolean(root, "hosting")
            if (proxy == null && hosting == null) return null

            val countryCode = normalizeCountryCode(optNullableNonBlankString(root, "countryCode"))
            val asRaw = optNullableNonBlankString(root, "as")
            val orgRaw = optNullableNonBlankString(root, "org") ?: optNullableNonBlankString(root, "isp")

            return IpApiSourceData(
                countryCode = countryCode,
                asn = formatAsnLabel(asRaw, orgRaw),
                proxy = proxy,
                hosting = hosting,
            )
        }

        fun mergeIpPuritySignals(
            ipq: IpQuerySourceData?,
            ipapi: IpApiSourceData?,
        ): IpPuritySignals {
            val sourcesUsed = ArrayList<String>(2)
            if (ipq != null) sourcesUsed.add("ipquery")
            if (ipapi != null) sourcesUsed.add("ip-api")
            if (sourcesUsed.isEmpty()) {
                return IpPuritySignals(ipRiskLevel = "unknown", sourcesUsed = sourcesUsed)
            }

            val ipqCc = ipq?.countryCode
            val ipapiCc = ipapi?.countryCode
            val countryCode = when {
                ipqCc != null && isAiTraceCountryBlocked(ipqCc) -> ipqCc
                ipapiCc != null && isAiTraceCountryBlocked(ipapiCc) -> ipapiCc
                else -> ipqCc ?: ipapiCc
            }
            val ipAsn = ipq?.asn ?: ipapi?.asn
            val riskScore = ipq?.riskScore

            val isProxyFlag = ipapi?.proxy == true || ipq?.isProxy == true
            val isTorFlag = ipq?.isTor == true
            val isVpnFlag = ipq?.isVpn == true
            val isHostingFlag = ipq?.isDatacenter == true || ipapi?.hosting == true

            val isProxyRisk = isProxyFlag || isTorFlag || (riskScore != null && riskScore >= 80)
            val isDatacenter = isHostingFlag || isVpnFlag

            val flags = ArrayList<String>()
            if (isProxyFlag) flags.add("proxy")
            if (isTorFlag) flags.add("tor")
            if (isVpnFlag) flags.add("vpn")
            if (isHostingFlag) flags.add("datacenter")
            val isMediumRiskScore = riskScore != null && riskScore in 50..79
            if (riskScore != null && riskScore >= 50) {
                flags.add("risk=$riskScore")
            }
            val ipRiskFlags = flags.takeIf { it.isNotEmpty() }?.joinToString(",")

            val anyProxyConfirmedFalse = ipq?.isProxy == false || ipapi?.proxy == false
            val anyDcConfirmedFalse = ipq?.isDatacenter == false || ipapi?.hosting == false

            val (ipRiskLevel, ipClean) = when {
                isProxyRisk -> "proxy_risk" to false
                isDatacenter || isMediumRiskScore -> "datacenter" to false
                anyProxyConfirmedFalse && anyDcConfirmedFalse -> "clean" to true
                else -> "unknown" to null
            }

            return IpPuritySignals(
                countryCode = countryCode,
                ipClean = ipClean,
                ipRiskLevel = ipRiskLevel,
                ipAsn = ipAsn,
                ipRiskFlags = ipRiskFlags,
                riskScore = riskScore,
                sourcesUsed = sourcesUsed,
            )
        }

        fun evaluateWindsurfSemanticUnlock(
            api: WindsurfApiResponseSignals,
            ip: IpPuritySignals,
        ): Pair<Boolean, String> {
            val countryCode = normalizeCountryCode(ip.countryCode)
            val geoBlocked = countryCode != null && isAiTraceCountryBlocked(countryCode)

            val (apiOk, apiReason) = when (val status = api.status) {
                null -> false to "request_failed"
                else -> {
                    val bodyLower = api.body.orEmpty().lowercase()
                    val markerBlocked = WINDSURF_BLOCK_MARKERS.any { bodyLower.contains(it) }
                    when {
                        status == 403 || status == 429 || status == 451 || markerBlocked -> {
                            false to "blocked(status=$status,marker=$markerBlocked)"
                        }
                        status >= 500 -> {
                            false to "server_error(status=$status)"
                        }
                        status == 415 || status == 400 || status == 401 || status == 404 -> {
                            val hasGoogleVia = api.viaHeader?.lowercase()?.contains("google") == true
                            val ctLower = api.contentType?.lowercase().orEmpty()
                            val hasStructuredApiCt = ctLower.contains("json") ||
                                ctLower.contains("grpc") ||
                                ctLower.contains("connect")
                            val hasPlainCt = ctLower.contains("text/plain")
                            val gatewayOk = hasGoogleVia ||
                                api.hasAcceptPost ||
                                hasStructuredApiCt ||
                                (status == 415 && hasPlainCt)
                            if (gatewayOk) {
                                true to "ok(status=$status)"
                            } else {
                                false to "missing_gateway_signature(status=$status)"
                            }
                        }
                        else -> false to "unexpected_status($status)"
                    }
                }
            }

            val riskLevel = ip.ipRiskLevel.trim().ifEmpty { "unknown" }
            val isProxyRisk = riskLevel == "proxy_risk"
            val unlocked = apiOk && !geoBlocked && !isProxyRisk

            val reason = when {
                geoBlocked -> "geo_blocked"
                !apiOk -> "api_unreachable_or_blocked"
                isProxyRisk -> "high_risk_proxy_ip"
                riskLevel == "datacenter" -> "ok_datacenter_advisory"
                riskLevel == "clean" -> "ok_clean"
                else -> "ok_ip_risk_unavailable"
            }

            val flagsDisplay = ip.ipRiskFlags ?: ""
            val asnDisplay = ip.ipAsn ?: "NONE"
            val ccDisplay = countryCode ?: "NONE"
            val detail = "semantic_windsurf: unlocked=$unlocked, reason=$reason, api=$apiReason, ip_risk=$riskLevel, flags=[$flagsDisplay], asn=$asnDisplay, cc=$ccDisplay"
            return unlocked to detail
        }
    }
}
