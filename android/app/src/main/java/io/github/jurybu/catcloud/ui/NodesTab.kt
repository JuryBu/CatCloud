package io.github.jurybu.catcloud.ui

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.asPaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.jurybu.catcloud.data.MultiGroupRecord
import io.github.jurybu.catcloud.data.NodeFingerprint
import io.github.jurybu.catcloud.data.PreAccelDispatchStrategy
import io.github.jurybu.catcloud.data.PreAccelRelayRecord
import io.github.jurybu.catcloud.data.ProxyNodeRecord
import io.github.jurybu.catcloud.data.RouteMode
import io.github.jurybu.catcloud.data.ShareBundleCodec
import io.github.jurybu.catcloud.ui.theme.FloatingNavBarBottomClearance
import io.github.jurybu.catcloud.ui.theme.GlassCard
import io.github.jurybu.catcloud.ui.theme.LocalCatPalette
import java.util.Locale

private const val NODES_QUICK_REGION_LIMIT = 6
private const val CHAIN_TARGET_KEEP_LEGACY_SENTINEL = "__keep_legacy_raw__"

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun NodesTab(
    state: CatCloudUiState,
    initialSubTab: Int? = null,
    onConsumeInitialSubTab: () -> Unit = {},
    onSelectSingleNode: (String) -> Unit,
    onSelectGroup: (String) -> Unit,
    onSelectNodeInsideGroup: (groupId: String, nodeId: String) -> Unit,
    onDeleteGroup: (String) -> Unit = {},
    onDeleteNode: (String) -> Unit,
    onTestTargetedLatencies: (nodeIds: List<String>, scopeLabel: String) -> Unit,
    onStartThroughputTest: (Set<String>, Boolean) -> Unit,
    onStartPurityTest: (Set<String>) -> Unit,
    onStopSpeedTest: () -> Unit,
    onSelectActiveRelay: (String) -> Unit,
    onSetPreAccelDispatchStrategy: (PreAccelDispatchStrategy) -> Unit,
    onTogglePreAccelAutoFailover: (Boolean) -> Unit,
    onDeleteRelay: (String) -> Unit,
    onProbeRelaysLatency: () -> Unit,
    onOpenImportSheet: () -> Unit,
    onSetNodeChainDialer: (nodeId: String, chainTarget: String?) -> Unit = { _, _ -> },
    onCloneNodeWithChain: (sourceNodeId: String, chainTarget: String?, customName: String?) -> Unit = { _, _, _ -> },
) {
    val palette = LocalCatPalette.current
    val bottomBarClearance = FloatingNavBarBottomClearance +
        WindowInsets.navigationBars.asPaddingValues().calculateBottomPadding()
    var subTab by remember { mutableIntStateOf(initialSubTab ?: 0) }
    LaunchedEffect(initialSubTab) {
        if (initialSubTab != null) {
            subTab = initialSubTab
            onConsumeInitialSubTab()
        }
    }
    var selectedRegion by remember { mutableStateOf(RegionMeta.ALL_CODE) }
    var searchQuery by remember { mutableStateOf("") }
    var showAllRegionsDialog by remember { mutableStateOf(false) }
    var multiSelectMode by remember { mutableStateOf(false) }
    var checkedIds by remember { mutableStateOf(setOf<String>()) }
    var throughputWithPreAccel by remember { mutableStateOf(state.settings.preaccelEnabled) }
    var pendingDeleteNode by remember { mutableStateOf<ProxyNodeRecord?>(null) }
    var pendingDeleteGroup by remember { mutableStateOf<MultiGroupRecord?>(null) }
    var pendingChainEditNode by remember { mutableStateOf<ProxyNodeRecord?>(null) }
    var pendingDeleteRelay by remember { mutableStateOf<PreAccelRelayRecord?>(null) }
    val allNodeById = remember(state.nodes) { state.nodes.associateBy { it.id } }
    val allGroupById = remember(state.groups) { state.groups.associateBy { it.id } }
    val effectiveActiveGroupId = if (state.settings.routeMode == RouteMode.GROUP) {
        state.settings.activeGroupId
    } else {
        null
    }
    val chainOnlyGroupIds = remember(state.groups, state.nodes, effectiveActiveGroupId) {
        ShareBundleCodec.identifyChainOnlyGroupIds(
            groups = state.groups,
            nodes = state.nodes,
            activeGroupId = effectiveActiveGroupId,
        )
    }
    var expandedGroupId by remember(effectiveActiveGroupId, state.groups, chainOnlyGroupIds) {
        mutableStateOf(
            effectiveActiveGroupId?.takeIf { id ->
                state.groups.any { it.id == id } && !chainOnlyGroupIds.contains(id)
            }
                ?: state.groups.firstOrNull { !chainOnlyGroupIds.contains(it.id) }?.id
                ?: state.groups.firstOrNull()?.id,
        )
    }

    val regionBuckets = remember(state.nodes) {
        RegionMeta.buildBuckets(state.nodes, enabledOnly = false)
    }
    val quickBuckets = remember(regionBuckets, selectedRegion) {
        val top = regionBuckets.take(NODES_QUICK_REGION_LIMIT)
        if (selectedRegion == RegionMeta.ALL_CODE || top.any { it.code == selectedRegion }) {
            top
        } else {
            val chosen = regionBuckets.firstOrNull { it.code == selectedRegion }
            if (chosen != null) listOf(chosen) + top.take(NODES_QUICK_REGION_LIMIT - 1) else top
        }
    }
    val filteredNodes = remember(state.nodes, selectedRegion, searchQuery) {
        RegionMeta.filterNodes(
            nodes = state.nodes,
            selectedRegion = selectedRegion,
            searchQuery = searchQuery,
            enabledOnly = false,
        )
    }
    val enabledFilteredNodeIds = remember(filteredNodes) {
        filteredNodes.filter { it.enabled }.map { it.id }
    }
    val latencyScopeLabel = remember(selectedRegion, searchQuery) {
        when {
            searchQuery.isNotBlank() -> "测筛选延迟"
            selectedRegion == RegionMeta.ALL_CODE -> "测全部延迟"
            else -> "测${RegionMeta.zhNameOf(selectedRegion)}延迟"
        }
    }
    val latencyButtonText = remember(selectedRegion, searchQuery, enabledFilteredNodeIds.size) {
        when {
            searchQuery.isNotBlank() -> "测筛选 (${enabledFilteredNodeIds.size})"
            selectedRegion == RegionMeta.ALL_CODE -> "测延迟"
            else -> "测本区 (${enabledFilteredNodeIds.size})"
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(Color.Transparent)
            .statusBarsPadding()
            .padding(horizontal = 16.dp),
    ) {
        Spacer(Modifier.height(10.dp))

        // Header + actions
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Text("节点与提速", color = palette.textPrimary, fontSize = 20.sp, fontWeight = FontWeight.Bold)
            Row(verticalAlignment = Alignment.CenterVertically) {
                if (subTab == 0) {
                    TextButton(
                        enabled = enabledFilteredNodeIds.isNotEmpty() || state.speedTestProgress.running,
                        onClick = {
                            if (state.speedTestProgress.running) {
                                onStopSpeedTest()
                            } else {
                                onTestTargetedLatencies(enabledFilteredNodeIds, latencyScopeLabel)
                            }
                        },
                    ) {
                        Text(
                            text = if (state.speedTestProgress.running) "停止" else latencyButtonText,
                            color = if (state.speedTestProgress.running) palette.danger else palette.accentStarBlue,
                            fontSize = 13.sp,
                            fontWeight = FontWeight.Medium,
                        )
                    }
                    TextButton(onClick = {
                        multiSelectMode = !multiSelectMode
                        if (!multiSelectMode) checkedIds = emptySet()
                    }) {
                        Text(if (multiSelectMode) "退出多选" else "测上下行", fontSize = 13.sp)
                    }
                } else if (subTab == 1) {
                    TextButton(
                        enabled = state.relays.isNotEmpty() || state.speedTestProgress.running,
                        onClick = {
                            if (state.speedTestProgress.running) onStopSpeedTest() else onProbeRelaysLatency()
                        },
                    ) {
                        Text(
                            text = if (state.speedTestProgress.running) "停止" else "测中转",
                            color = if (state.speedTestProgress.running) palette.danger else palette.accentStarBlue,
                            fontSize = 13.sp,
                        )
                    }
                }
                IconButton(onClick = onOpenImportSheet) {
                    Icon(CatIcons.Add, contentDescription = "导入与同步", tint = palette.accentStarBlue)
                }
            }
        }

        // 3-way glass segmented tabs: 全部节点 | 国内提速 | 多选组
        GlassCard(
            modifier = Modifier.fillMaxWidth(),
            cornerRadius = 14.dp,
        ) {
            Row(modifier = Modifier.padding(4.dp), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                val activeTextColor = if (palette.isDark) Color(0xFF0A1320) else Color.White
                listOf("全部节点", "国内提速", "多选组").forEachIndexed { idx, label ->
                    val selected = subTab == idx
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .clip(RoundedCornerShape(10.dp))
                            .background(if (selected) palette.accentStarBlue else Color.Transparent)
                            .clickable { subTab = idx }
                            .padding(vertical = 8.dp),
                        contentAlignment = Alignment.Center,
                    ) {
                        Text(
                            text = label,
                            color = if (selected) activeTextColor else palette.textSecondary,
                            fontSize = 13.sp,
                            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal,
                        )
                    }
                }
            }
        }

        // Speed test progress bar
        if (state.speedTestProgress.running) {
            Spacer(Modifier.height(8.dp))
            GlassCard(
                modifier = Modifier.fillMaxWidth(),
                cornerRadius = 12.dp,
                borderColor = palette.accentStarBlue.copy(alpha = 0.45f),
            ) {
                Column(modifier = Modifier.padding(10.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = "${state.speedTestProgress.modeLabel} ${state.speedTestProgress.completed}/${state.speedTestProgress.total} ${state.speedTestProgress.currentNodeName}".trim(),
                            color = palette.textPrimary,
                            fontSize = 12.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f),
                        )
                        TextButton(onClick = onStopSpeedTest) {
                            Text("停止", color = palette.danger)
                        }
                    }
                    val progress = if (state.speedTestProgress.total > 0) {
                        (state.speedTestProgress.completed.toFloat() / state.speedTestProgress.total.toFloat())
                            .coerceIn(0f, 1f)
                    } else 0f
                    LinearProgressIndicator(
                        progress = { progress },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(5.dp)
                            .clip(CircleShape),
                        color = palette.accentStarBlue,
                        trackColor = palette.border,
                    )
                }
            }
        }

        Spacer(Modifier.height(8.dp))

        when (subTab) {
            0 -> {
                // Search field + popular Chinese flag region filter chips
                OutlinedTextField(
                    value = searchQuery,
                    onValueChange = { searchQuery = it },
                    placeholder = { Text("搜地区或节点名（如 台湾 / HK / 家宽）", fontSize = 13.sp) },
                    leadingIcon = {
                        Icon(
                            imageVector = CatIcons.Search,
                            contentDescription = null,
                            tint = palette.textSecondary,
                            modifier = Modifier.size(18.dp),
                        )
                    },
                    trailingIcon = {
                        if (searchQuery.isNotEmpty()) {
                            IconButton(onClick = { searchQuery = "" }) {
                                Icon(
                                    imageVector = CatIcons.Close,
                                    contentDescription = "清除搜索",
                                    tint = palette.textSecondary,
                                    modifier = Modifier.size(16.dp),
                                )
                            }
                        }
                    },
                    singleLine = true,
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier.fillMaxWidth(),
                )

                Spacer(Modifier.height(8.dp))

                LazyRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    item(key = RegionMeta.ALL_CODE) {
                        FilterChip(
                            selected = selectedRegion == RegionMeta.ALL_CODE,
                            onClick = { selectedRegion = RegionMeta.ALL_CODE },
                            label = { Text("🌐 全部 (${state.nodes.size})", fontSize = 12.sp) },
                        )
                    }
                    items(quickBuckets, key = { it.code }) { bucket ->
                        FilterChip(
                            selected = selectedRegion == bucket.code,
                            onClick = { selectedRegion = bucket.code },
                            label = { Text(bucket.chipLabel, fontSize = 12.sp) },
                        )
                    }
                    if (regionBuckets.size > NODES_QUICK_REGION_LIMIT) {
                        item(key = "__ALL_REGIONS__") {
                            FilterChip(
                                selected = false,
                                onClick = { showAllRegionsDialog = true },
                                label = {
                                    Row(verticalAlignment = Alignment.CenterVertically) {
                                        Text("全部地区 (${regionBuckets.size})", fontSize = 12.sp)
                                        Spacer(Modifier.width(2.dp))
                                        Icon(
                                            imageVector = CatIcons.ExpandMore,
                                            contentDescription = null,
                                            modifier = Modifier.size(14.dp),
                                        )
                                    }
                                },
                            )
                        }
                    }
                }

                // Multi-select serial throughput & WSF/IP purity action bar
                if (multiSelectMode) {
                    Spacer(Modifier.height(6.dp))
                    GlassCard(
                        modifier = Modifier.fillMaxWidth(),
                        cornerRadius = 14.dp,
                    ) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 12.dp, vertical = 8.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Text("443 提速对照", color = palette.textSecondary, fontSize = 12.sp)
                                    Spacer(Modifier.width(6.dp))
                                    Switch(
                                        checked = throughputWithPreAccel,
                                        onCheckedChange = { throughputWithPreAccel = it },
                                    )
                                }
                                Text(
                                    text = "已勾选 ${checkedIds.size} 个",
                                    color = palette.textSecondary,
                                    fontSize = 12.sp,
                                )
                            }
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Button(
                                    modifier = Modifier.weight(1f),
                                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                                    enabled = checkedIds.isNotEmpty() && !state.speedTestProgress.running,
                                    onClick = { onStartThroughputTest(checkedIds, throughputWithPreAccel) },
                                ) {
                                    Text("测上下行", fontSize = 12.sp, maxLines = 1)
                                }
                                OutlinedButton(
                                    modifier = Modifier.weight(1f),
                                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                                    enabled = checkedIds.isNotEmpty() && !state.speedTestProgress.running,
                                    onClick = { onStartPurityTest(checkedIds) },
                                ) {
                                    Text("测 WSF/纯净度", fontSize = 12.sp, maxLines = 1)
                                }
                            }
                        }
                    }
                }

                Spacer(Modifier.height(8.dp))

                if (filteredNodes.isEmpty()) {
                    EmptyPlaceholder(
                        message = if (state.nodes.isEmpty()) {
                            "暂无节点，点击右上角「+」扫码同步或导入"
                        } else {
                            "当前地区或搜索关键词下暂无匹配节点"
                        },
                        buttonLabel = if (state.nodes.isEmpty()) "立即导入 / 扫码同步" else "重置筛选",
                    ) {
                        if (state.nodes.isEmpty()) {
                            onOpenImportSheet()
                        } else {
                            selectedRegion = RegionMeta.ALL_CODE
                            searchQuery = ""
                        }
                    }
                } else {
                    LazyColumn(
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                        contentPadding = PaddingValues(bottom = bottomBarClearance),
                    ) {
                        items(filteredNodes, key = { it.id }) { node ->
                            val isActive = state.settings.routeMode == RouteMode.SINGLE &&
                                state.settings.activeSingleNodeId == node.id
                            val isChecked = checkedIds.contains(node.id)
                            GlassCard(
                                modifier = Modifier.fillMaxWidth(),
                                cornerRadius = 15.dp,
                                containerColor = if (isActive) palette.mintSingleBg else null,
                                borderColor = if (isActive) palette.mintSingle else null,
                                borderWidth = if (isActive) 1.5.dp else 1.dp,
                                onClick = {
                                    if (multiSelectMode) {
                                        checkedIds = if (isChecked) checkedIds - node.id else checkedIds + node.id
                                    } else {
                                        onSelectSingleNode(node.id)
                                    }
                                },
                            ) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(horizontal = 12.dp, vertical = 10.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    if (multiSelectMode) {
                                        Checkbox(
                                            checked = isChecked,
                                            onCheckedChange = { c ->
                                                checkedIds = if (c) checkedIds + node.id else checkedIds - node.id
                                            },
                                        )
                                    }
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = node.name,
                                            color = palette.textPrimary,
                                            fontSize = 14.sp,
                                            fontWeight = FontWeight.Medium,
                                            maxLines = 2,
                                            lineHeight = 18.sp,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                        Spacer(Modifier.height(3.dp))
                                        val effRegion = RegionMeta.effectiveCodeOf(node)
                                        val speedTag = buildString {
                                            append("${RegionMeta.flagOf(effRegion)} ${RegionMeta.zhNameOf(effRegion)}")
                                            append(" · ${node.protocol.uppercase()}")
                                            if (node.lastDownMbps != null || node.lastUpMbps != null) {
                                                append(" · ")
                                                node.lastDownMbps?.let {
                                                    append("↓${String.format(Locale.US, "%.1f", it)}")
                                                }
                                                node.lastUpMbps?.let {
                                                    append(" ↑${String.format(Locale.US, "%.1f", it)}")
                                                }
                                                append(" Mbps")
                                            }
                                            when (node.windsurfUnlocked) {
                                                true -> append(" · WSF✓")
                                                false -> append(" · WSF✗")
                                                null -> Unit
                                            }
                                            when (node.ipRiskLevel?.lowercase()) {
                                                "clean" -> append(" · 纯净")
                                                "datacenter" -> append(" · 机房")
                                                "proxy_risk" -> append(" · 风险IP")
                                            }
                                        }
                                        Text(
                                            text = speedTag,
                                            color = palette.textSecondary,
                                            fontSize = 11.sp,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                        val chainFront = resolveChainHopDisplayName(node, allNodeById, allGroupById)
                                        if (!chainFront.isNullOrBlank()) {
                                            Spacer(Modifier.height(2.dp))
                                            Text(
                                                text = "🔗 经 $chainFront",
                                                color = palette.accentStarBlue,
                                                fontSize = 10.sp,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis,
                                            )
                                        }
                                    }
                                    Spacer(Modifier.width(6.dp))
                                    Text(
                                        text = node.lastLatencyMs?.let { "${it}ms" } ?: "--",
                                        color = when {
                                            node.lastLatencyMs == null -> palette.textSecondary
                                            node.lastLatencyMs < 260 -> palette.latencyGood
                                            else -> palette.latencyWarn
                                        },
                                        fontSize = 12.sp,
                                        fontWeight = FontWeight.SemiBold,
                                    )
                                    if (!multiSelectMode) {
                                        TextButton(
                                            onClick = { pendingChainEditNode = node },
                                            contentPadding = PaddingValues(horizontal = 6.dp, vertical = 0.dp),
                                        ) {
                                            Text(
                                                text = if (node.hasEffectiveChainDialer()) "链式" else "接力",
                                                color = if (node.hasEffectiveChainDialer()) palette.accentStarBlue else palette.textSecondary,
                                                fontSize = 11.sp,
                                            )
                                        }
                                        IconButton(onClick = { pendingDeleteNode = node }) {
                                            Icon(
                                                CatIcons.Delete,
                                                contentDescription = "删除节点",
                                                tint = palette.textSecondary,
                                                modifier = Modifier.size(18.dp),
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            1 -> {
                // Domestic :443 Pre-Acceleration relays (AUTO = resilient fallback; LOAD_BALANCE = explicit opt-in)
                val enabledRelays = remember(state.relays) { state.relays.filter { it.enabled } }
                val relaySelection = remember(enabledRelays) { NodeFingerprint.selectPhysicalHostRelays(enabledRelays) }
                val primaryRelayIds = remember(relaySelection) {
                    relaySelection.primaryHostRelays.map { it.id }.toSet()
                }
                val multiCloudLbActive = relaySelection.distinctHostCount >= 2 &&
                    state.settings.preaccelDispatchStrategy == PreAccelDispatchStrategy.LOAD_BALANCE

                GlassCard(
                    modifier = Modifier.fillMaxWidth(),
                    cornerRadius = 15.dp,
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 14.dp, vertical = 10.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text("国内 204 自动主备", color = palette.textPrimary, fontSize = 14.sp, fontWeight = FontWeight.Medium)
                                Text("优先走主中转 443 提速，故障时自动切备或保通直连", color = palette.textSecondary, fontSize = 11.sp)
                            }
                            Switch(
                                checked = state.settings.preaccelAutoFailover,
                                onCheckedChange = onTogglePreAccelAutoFailover,
                            )
                        }
                        if (relaySelection.distinctHostCount >= 2) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                FilterChip(
                                    selected = !multiCloudLbActive,
                                    onClick = { onSetPreAccelDispatchStrategy(PreAccelDispatchStrategy.AUTO) },
                                    label = { Text("自动主备（推荐）", fontSize = 12.sp) },
                                )
                                FilterChip(
                                    selected = multiCloudLbActive,
                                    onClick = { onSetPreAccelDispatchStrategy(PreAccelDispatchStrategy.LOAD_BALANCE) },
                                    label = { Text("多云均衡 · ${relaySelection.distinctHostCount}云", fontSize = 12.sp) },
                                )
                            }
                        }
                    }
                }
                Spacer(Modifier.height(10.dp))
                if (state.relays.isEmpty()) {
                    EmptyPlaceholder("暂无国内 :443 提速中转，支持扫码或粘贴 mmrelay://v1 导入") {
                        onOpenImportSheet()
                    }
                } else {
                    LazyColumn(
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                        contentPadding = PaddingValues(bottom = bottomBarClearance),
                    ) {
                        items(state.relays, key = { it.id }) { relay ->
                            val isPinnedPrimary = !multiCloudLbActive && (
                                state.settings.preaccelActiveRelayId == relay.id ||
                                    (state.settings.preaccelActiveRelayId == null && relay == enabledRelays.firstOrNull())
                                )
                            val isLbPrimary = multiCloudLbActive && relay.enabled && primaryRelayIds.contains(relay.id)
                            val isLbSecondary = multiCloudLbActive && relay.enabled && !primaryRelayIds.contains(relay.id)
                            val highlight = isPinnedPrimary || isLbPrimary
                            GlassCard(
                                modifier = Modifier.fillMaxWidth(),
                                cornerRadius = 15.dp,
                                containerColor = if (highlight) palette.warmGoldGroupBg else null,
                                borderColor = if (highlight) palette.warmGoldGroup else null,
                                borderWidth = if (highlight) 1.5.dp else 1.dp,
                                onClick = { onSelectActiveRelay(relay.id) },
                            ) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(horizontal = 14.dp, vertical = 12.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Row(
                                            verticalAlignment = Alignment.CenterVertically,
                                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                                        ) {
                                            Text(
                                                text = if (isPinnedPrimary) "★ ${relay.name}" else relay.name,
                                                color = palette.textPrimary,
                                                fontSize = 14.sp,
                                                fontWeight = FontWeight.SemiBold,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis,
                                                modifier = Modifier.weight(1f, fill = false),
                                            )
                                            if (isLbPrimary || isLbSecondary) {
                                                val roleColor = if (isLbPrimary) palette.warmGoldGroup else palette.textSecondary
                                                Surface(
                                                    shape = RoundedCornerShape(6.dp),
                                                    color = roleColor.copy(alpha = 0.14f),
                                                ) {
                                                    Text(
                                                        text = if (isLbPrimary) "均衡" else "兜底",
                                                        color = roleColor,
                                                        fontSize = 10.sp,
                                                        fontWeight = FontWeight.SemiBold,
                                                        modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                                                    )
                                                }
                                            }
                                            if (relay.supportsIpv6) {
                                                Surface(
                                                    shape = RoundedCornerShape(6.dp),
                                                    color = palette.accentStarBlue.copy(alpha = 0.14f),
                                                ) {
                                                    Text(
                                                        text = "IPv6",
                                                        color = palette.accentStarBlue,
                                                        fontSize = 10.sp,
                                                        fontWeight = FontWeight.SemiBold,
                                                        modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                                                    )
                                                }
                                            }
                                        }
                                        Text(
                                            text = "${relay.protocol.uppercase()} :${relay.port} · ${relay.region.ifBlank { "国内" }}",
                                            color = palette.textSecondary,
                                            fontSize = 12.sp,
                                        )
                                    }
                                    val probeMs = relay.lastProbeMs
                                    val badgeColor = when {
                                        probeMs == null -> palette.textSecondary
                                        probeMs < 80 -> palette.latencyGood
                                        probeMs < 180 -> palette.latencyWarn
                                        else -> palette.danger
                                    }
                                    Surface(
                                        shape = RoundedCornerShape(8.dp),
                                        color = badgeColor.copy(alpha = 0.14f),
                                        border = BorderStroke(1.dp, badgeColor.copy(alpha = 0.35f)),
                                    ) {
                                        Text(
                                            text = probeMs?.let { "$it ms" } ?: "--",
                                            color = badgeColor,
                                            fontSize = 11.sp,
                                            fontWeight = FontWeight.SemiBold,
                                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                                        )
                                    }
                                    Spacer(Modifier.width(4.dp))
                                    IconButton(onClick = { pendingDeleteRelay = relay }) {
                                        Icon(CatIcons.Delete, contentDescription = "删除中转", tint = palette.textSecondary, modifier = Modifier.size(18.dp))
                                    }
                                }
                            }
                        }
                    }
                }
            }

            2 -> {
                // Smart multi-select groups with expandable member switching & per-group latency probe
                val orderedGroups = remember(state.groups, effectiveActiveGroupId, chainOnlyGroupIds) {
                    val activeId = effectiveActiveGroupId?.takeUnless { chainOnlyGroupIds.contains(it) }
                    val active = if (activeId.isNullOrBlank()) emptyList() else state.groups.filter { it.id == activeId }
                    val businessRest = state.groups.filter { it.id != activeId && !chainOnlyGroupIds.contains(it.id) }
                    val chainPools = state.groups.filter { it.id != activeId && chainOnlyGroupIds.contains(it.id) }
                    active + businessRest + chainPools
                }
                val nodeById = allNodeById

                if (orderedGroups.isEmpty()) {
                    EmptyPlaceholder("暂无智能多选组，从桌面端扫码同步即可自动增量合并") {
                        onOpenImportSheet()
                    }
                } else {
                    LazyColumn(
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                        contentPadding = PaddingValues(bottom = bottomBarClearance),
                    ) {
                        items(orderedGroups, key = { it.id }) { group ->
                            val isChainPool = chainOnlyGroupIds.contains(group.id)
                            val isActive = !isChainPool && state.settings.routeMode == RouteMode.GROUP &&
                                state.settings.activeGroupId == group.id
                            val isExpanded = expandedGroupId == group.id
                            val isLbGroup = group.mode.trim().lowercase().startsWith("load_balance")
                            val members = group.memberNodeIds
                                .distinct()
                                .mapNotNull { id -> nodeById[id]?.takeIf { it.enabled } }
                            val activeNodeName = group.activeNodeId?.let { aid ->
                                nodeById[aid]?.name
                            } ?: members.firstOrNull()?.name ?: "自动择优"

                            GlassCard(
                                modifier = Modifier.fillMaxWidth(),
                                cornerRadius = 16.dp,
                                containerColor = if (isActive) palette.warmGoldGroupBg else null,
                                borderColor = if (isActive) palette.warmGoldGroup else null,
                                borderWidth = if (isActive) 1.5.dp else 1.dp,
                            ) {
                                Column(modifier = Modifier.fillMaxWidth()) {
                                    Column(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .clickable {
                                                expandedGroupId = if (isExpanded) null else group.id
                                            }
                                            .padding(horizontal = 14.dp, vertical = 12.dp),
                                    ) {
                                        Row(
                                            modifier = Modifier.fillMaxWidth(),
                                            horizontalArrangement = Arrangement.SpaceBetween,
                                            verticalAlignment = Alignment.CenterVertically,
                                        ) {
                                            Row(
                                                modifier = Modifier.weight(1f),
                                                verticalAlignment = Alignment.CenterVertically,
                                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                            ) {
                                                Text(
                                                    text = group.name,
                                                    color = palette.textPrimary,
                                                    fontSize = 15.sp,
                                                    fontWeight = FontWeight.SemiBold,
                                                    maxLines = 1,
                                                    overflow = TextOverflow.Ellipsis,
                                                    modifier = Modifier.weight(1f, fill = false),
                                                )
                                                if (isChainPool) {
                                                    Surface(
                                                        shape = RoundedCornerShape(6.dp),
                                                        color = palette.accentStarBlue.copy(alpha = 0.16f),
                                                    ) {
                                                        Text(
                                                            text = "前置池",
                                                            color = palette.accentStarBlue,
                                                            fontSize = 10.sp,
                                                            fontWeight = FontWeight.SemiBold,
                                                            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                                                        )
                                                    }
                                                }
                                                if (group.independentRouting) {
                                                    Surface(
                                                        shape = RoundedCornerShape(6.dp),
                                                        color = palette.accentStarBlue.copy(alpha = 0.14f),
                                                    ) {
                                                        Text(
                                                            text = "独立分流",
                                                            color = palette.accentStarBlue,
                                                            fontSize = 10.sp,
                                                            fontWeight = FontWeight.SemiBold,
                                                            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                                                        )
                                                    }
                                                }
                                            }
                                            Row(
                                                verticalAlignment = Alignment.CenterVertically,
                                                horizontalArrangement = Arrangement.spacedBy(2.dp),
                                            ) {
                                                Text(
                                                    text = if (isActive) "当前生效" else "${members.size} 个成员",
                                                    color = if (isActive) palette.warmGoldGroup else palette.textSecondary,
                                                    fontSize = 12.sp,
                                                    fontWeight = if (isActive) FontWeight.SemiBold else FontWeight.Normal,
                                                )
                                                IconButton(
                                                    onClick = { pendingDeleteGroup = group },
                                                    modifier = Modifier.size(30.dp),
                                                ) {
                                                    Icon(
                                                        CatIcons.Delete,
                                                        contentDescription = "删除多选组",
                                                        tint = palette.textSecondary,
                                                        modifier = Modifier.size(16.dp),
                                                    )
                                                }
                                            }
                                        }
                                        Spacer(Modifier.height(4.dp))
                                        Text(
                                            text = when {
                                                isChainPool && isLbGroup -> "均衡前置池（自动分发 ${members.size} 个成员） · 模式：${friendlyGroupModeLabel(group.mode)}"
                                                isLbGroup -> "均衡自动分发（${members.size} 个成员） · 模式：${friendlyGroupModeLabel(group.mode)}"
                                                else -> "活跃节点：$activeNodeName · 模式：${friendlyGroupModeLabel(group.mode)}"
                                            },
                                            color = palette.textSecondary,
                                            fontSize = 12.sp,
                                            maxLines = 2,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                        Spacer(Modifier.height(8.dp))
                                        Row(
                                            modifier = Modifier.fillMaxWidth(),
                                            horizontalArrangement = Arrangement.SpaceBetween,
                                            verticalAlignment = Alignment.CenterVertically,
                                        ) {
                                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                                if (!isActive && !isChainPool) {
                                                    OutlinedButton(
                                                        onClick = { onSelectGroup(group.id) },
                                                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                                                        shape = RoundedCornerShape(10.dp),
                                                    ) {
                                                        Text("启用此组", fontSize = 12.sp)
                                                    }
                                                }
                                                OutlinedButton(
                                                    enabled = members.isNotEmpty() || state.speedTestProgress.running,
                                                    onClick = {
                                                        if (state.speedTestProgress.running) {
                                                            onStopSpeedTest()
                                                        } else {
                                                            onTestTargetedLatencies(
                                                                members.map { it.id },
                                                                "测本组延迟",
                                                            )
                                                        }
                                                    },
                                                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                                                    shape = RoundedCornerShape(10.dp),
                                                ) {
                                                    Text(
                                                        text = if (state.speedTestProgress.running) "停止" else "测本组延迟 (${members.size})",
                                                        fontSize = 12.sp,
                                                    )
                                                }
                                            }
                                            Text(
                                                text = if (isExpanded) "收起成员 ▴" else "展开成员 ▾",
                                                color = palette.accentStarBlue,
                                                fontSize = 12.sp,
                                                fontWeight = FontWeight.Medium,
                                            )
                                        }
                                    }

                                    AnimatedVisibility(visible = isExpanded) {
                                        Column(modifier = Modifier.fillMaxWidth()) {
                                            HorizontalDivider(color = palette.border.copy(alpha = 0.7f))
                                            if (members.isEmpty()) {
                                                Text(
                                                    text = "本组暂无可用成员节点",
                                                    color = palette.textSecondary,
                                                    fontSize = 12.sp,
                                                    modifier = Modifier.padding(14.dp),
                                                )
                                            } else {
                                                if (isChainPool && isLbGroup) {
                                                    Text(
                                                        text = "该前置池为均衡模式，由均衡策略自动分发全部成员，不支持手动固定单个节点",
                                                        color = palette.textSecondary,
                                                        fontSize = 11.sp,
                                                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp),
                                                    )
                                                    HorizontalDivider(
                                                        color = palette.border.copy(alpha = 0.45f),
                                                        modifier = Modifier.padding(horizontal = 14.dp),
                                                    )
                                                }
                                                members.forEachIndexed { idx, member ->
                                                    val isSelectedMember = !isLbGroup && (isActive || isChainPool) && (
                                                        group.activeNodeId == member.id ||
                                                            (group.activeNodeId.isNullOrBlank() && idx == 0)
                                                        )
                                                    val canClickMember = !(isChainPool && isLbGroup)
                                                    val memberChainFront = resolveChainHopDisplayName(member, allNodeById, allGroupById)
                                                    Row(
                                                        modifier = Modifier
                                                            .fillMaxWidth()
                                                            .clickable(enabled = canClickMember) {
                                                                if (isLbGroup && !isChainPool) {
                                                                    onSelectGroup(group.id)
                                                                } else {
                                                                    onSelectNodeInsideGroup(group.id, member.id)
                                                                }
                                                            }
                                                            .background(
                                                                if (isSelectedMember) {
                                                                    (if (isChainPool) palette.accentStarBlue else palette.warmGoldGroup).copy(alpha = 0.12f)
                                                                } else {
                                                                    Color.Transparent
                                                                },
                                                            )
                                                            .padding(horizontal = 14.dp, vertical = 10.dp),
                                                        verticalAlignment = Alignment.CenterVertically,
                                                    ) {
                                                        Column(modifier = Modifier.weight(1f)) {
                                                            Text(
                                                                text = member.name,
                                                                color = palette.textPrimary,
                                                                fontSize = 13.sp,
                                                                fontWeight = if (isSelectedMember) FontWeight.SemiBold else FontWeight.Normal,
                                                                maxLines = 2,
                                                                overflow = TextOverflow.Ellipsis,
                                                            )
                                                            val memberRegion = RegionMeta.effectiveCodeOf(member)
                                                            Text(
                                                                text = "${RegionMeta.flagOf(memberRegion)} ${RegionMeta.zhNameOf(memberRegion)} · ${member.protocol.uppercase()}",
                                                                color = palette.textSecondary,
                                                                fontSize = 11.sp,
                                                            )
                                                            if (!memberChainFront.isNullOrBlank()) {
                                                                Text(
                                                                    text = "🔗 经 $memberChainFront",
                                                                    color = palette.accentStarBlue,
                                                                    fontSize = 10.sp,
                                                                    maxLines = 1,
                                                                    overflow = TextOverflow.Ellipsis,
                                                                )
                                                            }
                                                        }
                                                        Spacer(Modifier.width(8.dp))
                                                        Text(
                                                            text = member.lastLatencyMs?.let { "${it}ms" } ?: "--",
                                                            color = when {
                                                                member.lastLatencyMs == null -> palette.textSecondary
                                                                member.lastLatencyMs < 260 -> palette.latencyGood
                                                                else -> palette.latencyWarn
                                                            },
                                                            fontSize = 12.sp,
                                                            fontWeight = FontWeight.SemiBold,
                                                        )
                                                        if (isSelectedMember) {
                                                            Spacer(Modifier.width(6.dp))
                                                            Icon(
                                                                imageVector = CatIcons.Check,
                                                                contentDescription = "当前组内活跃",
                                                                tint = if (isChainPool) palette.accentStarBlue else palette.warmGoldGroup,
                                                                modifier = Modifier.size(16.dp),
                                                            )
                                                        }
                                                    }
                                                    if (idx < members.lastIndex) {
                                                        HorizontalDivider(
                                                            color = palette.border.copy(alpha = 0.45f),
                                                            modifier = Modifier.padding(horizontal = 14.dp),
                                                        )
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if (showAllRegionsDialog) {
        AllRegionsPickerDialog(
            buckets = regionBuckets,
            totalEnabledCount = state.nodes.size,
            selectedRegion = selectedRegion,
            onSelectRegion = { code ->
                selectedRegion = code
                showAllRegionsDialog = false
            },
            onDismiss = { showAllRegionsDialog = false },
        )
    }

    pendingChainEditNode?.let { target ->
        var frontFilter by remember(target.id) { mutableStateOf("") }
        val legacyRawFront = remember(target.id, target.chainDialerTarget, target.rawConfigJson) {
            target.legacyRawDialerProxy()
        }
        var selectedTarget by remember(target.id, legacyRawFront) {
            mutableStateOf(
                target.parsedChainDialerGroupId()?.let { ProxyNodeRecord.encodeGroupChainTarget(it) }
                    ?: target.parsedChainDialerNodeId()?.let { ProxyNodeRecord.encodeNodeChainTarget(it) }
                    ?: if (legacyRawFront != null) CHAIN_TARGET_KEEP_LEGACY_SENTINEL else null,
            )
        }
        val currentFrontLabel = resolveChainHopDisplayName(target, allNodeById, allGroupById)
        val candidateGroups = remember(state.groups, frontFilter) {
            val q = frontFilter.trim().lowercase()
            state.groups.filter { g ->
                g.memberNodeIds.isNotEmpty() && (q.isEmpty() || g.name.lowercase().contains(q))
            }.take(12)
        }
        val candidateNodes = remember(state.nodes, target.id, frontFilter) {
            val q = frontFilter.trim().lowercase()
            state.nodes.filter { n ->
                n.enabled && n.id != target.id && !n.hasEffectiveChainDialer() &&
                    (q.isEmpty() || n.name.lowercase().contains(q))
            }.take(20)
        }
        AlertDialog(
            onDismissRequest = { pendingChainEditNode = null },
            title = {
                Text(
                    text = "链式前置接力",
                    fontSize = 17.sp,
                    fontWeight = FontWeight.Bold,
                )
            },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        text = "落地节点：${target.name}",
                        color = palette.textPrimary,
                        fontSize = 13.sp,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Text(
                        text = if (currentFrontLabel != null) "当前前置：$currentFrontLabel" else "当前：直连（未绑定前置）",
                        color = palette.accentStarBlue,
                        fontSize = 12.sp,
                    )
                    OutlinedTextField(
                        value = frontFilter,
                        onValueChange = { frontFilter = it },
                        placeholder = { Text("筛选前置组或前置节点名", fontSize = 12.sp) },
                        singleLine = true,
                        shape = RoundedCornerShape(10.dp),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    LazyColumn(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(190.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        if (legacyRawFront != null) {
                            item(key = "__keep_legacy__") {
                                val isSel = selectedTarget == CHAIN_TARGET_KEEP_LEGACY_SENTINEL
                                Surface(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clickable { selectedTarget = CHAIN_TARGET_KEEP_LEGACY_SENTINEL },
                                    shape = RoundedCornerShape(10.dp),
                                    color = if (isSel) palette.accentStarBlue.copy(alpha = 0.14f) else palette.surfaceElevated,
                                    border = BorderStroke(1.dp, if (isSel) palette.accentStarBlue else palette.border),
                                ) {
                                    Text(
                                        text = "保持现有旧式前置 · $legacyRawFront",
                                        color = palette.textPrimary,
                                        fontSize = 12.sp,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                                    )
                                }
                            }
                        }
                        item(key = "__direct__") {
                            val isSel = selectedTarget == null
                            Surface(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable { selectedTarget = null },
                                shape = RoundedCornerShape(10.dp),
                                color = if (isSel) palette.mintSingleBg else palette.surfaceElevated,
                                border = BorderStroke(1.dp, if (isSel) palette.mintSingle else palette.border),
                            ) {
                                Text(
                                    text = "直连（无前置接力）",
                                    color = palette.textPrimary,
                                    fontSize = 12.sp,
                                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                                )
                            }
                        }
                        items(candidateGroups, key = { "grp:${it.id}" }) { grp ->
                            val encoded = ProxyNodeRecord.encodeGroupChainTarget(grp.id)
                            val isSel = selectedTarget == encoded
                            Surface(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable { selectedTarget = encoded },
                                shape = RoundedCornerShape(10.dp),
                                color = if (isSel) palette.warmGoldGroupBg else palette.surfaceElevated,
                                border = BorderStroke(1.dp, if (isSel) palette.warmGoldGroup else palette.border),
                            ) {
                                Text(
                                    text = "前置组 · ${grp.name} (${grp.memberNodeIds.size})",
                                    color = palette.textPrimary,
                                    fontSize = 12.sp,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                                )
                            }
                        }
                        items(candidateNodes, key = { "node:${it.id}" }) { fn ->
                            val encoded = ProxyNodeRecord.encodeNodeChainTarget(fn.id)
                            val isSel = selectedTarget == encoded
                            Surface(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable { selectedTarget = encoded },
                                shape = RoundedCornerShape(10.dp),
                                color = if (isSel) palette.accentStarBlue.copy(alpha = 0.14f) else palette.surfaceElevated,
                                border = BorderStroke(1.dp, if (isSel) palette.accentStarBlue else palette.border),
                            ) {
                                Text(
                                    text = fn.name,
                                    color = palette.textPrimary,
                                    fontSize = 12.sp,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                                )
                            }
                        }
                    }
                }
            },
            confirmButton = {
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    OutlinedButton(onClick = {
                        val id = target.id
                        val chosen = if (selectedTarget == CHAIN_TARGET_KEEP_LEGACY_SENTINEL) {
                            legacyRawFront?.let { rawName ->
                                state.groups.firstOrNull { it.name.trim() == rawName }
                                    ?.let { ProxyNodeRecord.encodeGroupChainTarget(it.id) }
                                    ?: state.nodes.firstOrNull { it.id != id && it.name.trim() == rawName }
                                        ?.let { ProxyNodeRecord.encodeNodeChainTarget(it.id) }
                            }
                        } else {
                            selectedTarget
                        }
                        pendingChainEditNode = null
                        onCloneNodeWithChain(id, chosen, null)
                    }) {
                        Text("克隆副本", fontSize = 12.sp)
                    }
                    Button(onClick = {
                        val id = target.id
                        val chosen = selectedTarget
                        pendingChainEditNode = null
                        if (chosen != CHAIN_TARGET_KEEP_LEGACY_SENTINEL) {
                            onSetNodeChainDialer(id, chosen)
                        }
                    }) {
                        Text("保存前置", fontSize = 12.sp)
                    }
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingChainEditNode = null }) { Text("取消") }
            },
        )
    }

    pendingDeleteGroup?.let { target ->
        AlertDialog(
            onDismissRequest = { pendingDeleteGroup = null },
            title = { Text("确认删除多选组？") },
            text = {
                Text(
                    "将从本地移除多选组「${target.name}」。若该组被用作链式前置池或兜底池，关联节点的引用也会一并解除（不会删除普通节点本身）。",
                )
            },
            confirmButton = {
                Button(onClick = {
                    val id = target.id
                    pendingDeleteGroup = null
                    onDeleteGroup(id)
                }) { Text("删除") }
            },
            dismissButton = {
                TextButton(onClick = { pendingDeleteGroup = null }) { Text("取消") }
            },
        )
    }

    pendingDeleteNode?.let { target ->
        AlertDialog(
            onDismissRequest = { pendingDeleteNode = null },
            title = { Text("确认删除节点？") },
            text = { Text("将从本地节点库移除「${target.name}」。") },
            confirmButton = {
                Button(onClick = {
                    val id = target.id
                    pendingDeleteNode = null
                    onDeleteNode(id)
                }) { Text("删除") }
            },
            dismissButton = {
                TextButton(onClick = { pendingDeleteNode = null }) { Text("取消") }
            },
        )
    }

    pendingDeleteRelay?.let { target ->
        AlertDialog(
            onDismissRequest = { pendingDeleteRelay = null },
            title = { Text("确认删除国内中转？") },
            text = { Text("将从本地移除中转线路「${target.name}」。") },
            confirmButton = {
                Button(onClick = {
                    val id = target.id
                    pendingDeleteRelay = null
                    onDeleteRelay(id)
                }) { Text("删除") }
            },
            dismissButton = {
                TextButton(onClick = { pendingDeleteRelay = null }) { Text("取消") }
            },
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ImportSyncBottomSheet(
    onDismiss: () -> Unit,
    onOpenQrScan: () -> Unit,
    onOpenPinDialog: () -> Unit,
    onImportClipboard: () -> Unit,
    onPickFile: () -> Unit,
) {
    val palette = LocalCatPalette.current
    ModalBottomSheet(
        onDismissRequest = onDismiss,
        containerColor = palette.surface,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .navigationBarsPadding()
                .padding(horizontal = 20.dp)
                .padding(bottom = 20.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Text("导入与多端扫码同步", color = palette.textPrimary, fontSize = 18.sp, fontWeight = FontWeight.Bold)
            Text(
                "端到端加密直传，仅按需读取剪贴板，绝不静默偷读。",
                color = palette.textSecondary,
                fontSize = 12.sp,
            )
            Button(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(14.dp),
                onClick = {
                    onDismiss()
                    onOpenQrScan()
                },
            ) {
                Icon(CatIcons.QrScan, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(8.dp))
                Text("扫二维码同步（局域网 / 接力 / 票据）")
            }
            OutlinedButton(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(14.dp),
                onClick = {
                    onDismiss()
                    onOpenPinDialog()
                },
            ) {
                Text("输入 6 位一次性配对码拉取")
            }
            OutlinedButton(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(14.dp),
                onClick = {
                    onDismiss()
                    onImportClipboard()
                },
            ) {
                Text("从剪贴板识别（节点 / 订阅链接 / 中转码）")
            }
            OutlinedButton(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(14.dp),
                onClick = {
                    onDismiss()
                    onPickFile()
                },
            ) {
                Text("选择本地文件（.zip / .ccsync / .yaml）")
            }
            Spacer(Modifier.height(2.dp))
            Text(
                text = "安卓系统安全沙盒下不支持强行读取其他代理软件的加密数据；推荐电脑扫码同步、粘贴订阅链接，或直接系统分享 .zip / .yaml 文件导入。",
                color = palette.textSecondary,
                fontSize = 11.sp,
                lineHeight = 16.sp,
            )
        }
    }
}

private fun friendlyGroupModeLabel(mode: String): String = when (mode.trim().lowercase()) {
    "sticky_best" -> "优选稳态"
    "conditional_pool" -> "条件轮换"
    "load_balance", "load_balance_consistent_hash", "load_balance_round_robin" -> "均衡分担"
    else -> "智能优选"
}

@Composable
private fun EmptyPlaceholder(
    message: String,
    buttonLabel: String = "立即导入 / 扫码同步",
    onAction: () -> Unit,
) {
    val palette = LocalCatPalette.current
    Box(
        modifier = Modifier
            .fillMaxSize()
            .navigationBarsPadding()
            .padding(bottom = FloatingNavBarBottomClearance),
        contentAlignment = Alignment.Center,
    ) {
        GlassCard(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 8.dp),
            cornerRadius = 18.dp,
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 24.dp, vertical = 28.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Text(message, color = palette.textSecondary, fontSize = 13.sp)
                Spacer(Modifier.height(12.dp))
                OutlinedButton(onClick = onAction, shape = RoundedCornerShape(14.dp)) {
                    Text(buttonLabel)
                }
            }
        }
    }
}
