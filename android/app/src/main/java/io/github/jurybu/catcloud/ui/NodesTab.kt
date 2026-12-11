package io.github.jurybu.catcloud.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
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
import io.github.jurybu.catcloud.data.NodeFingerprint
import io.github.jurybu.catcloud.data.PreAccelDispatchStrategy
import io.github.jurybu.catcloud.data.PreAccelRelayRecord
import io.github.jurybu.catcloud.data.ProxyNodeRecord
import io.github.jurybu.catcloud.data.RouteMode
import io.github.jurybu.catcloud.ui.theme.LocalCatPalette
import java.util.Locale

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun NodesTab(
    state: CatCloudUiState,
    initialSubTab: Int? = null,
    onConsumeInitialSubTab: () -> Unit = {},
    onSelectSingleNode: (String) -> Unit,
    onSelectGroup: (String) -> Unit,
    onDeleteNode: (String) -> Unit,
    onTestAllLatencies: () -> Unit,
    onStartThroughputTest: (Set<String>, Boolean) -> Unit,
    onStartPurityTest: (Set<String>) -> Unit,
    onStopSpeedTest: () -> Unit,
    onSelectActiveRelay: (String) -> Unit,
    onSetPreAccelDispatchStrategy: (PreAccelDispatchStrategy) -> Unit,
    onTogglePreAccelAutoFailover: (Boolean) -> Unit,
    onDeleteRelay: (String) -> Unit,
    onProbeRelaysLatency: () -> Unit,
    onOpenImportSheet: () -> Unit,
) {
    val palette = LocalCatPalette.current
    var subTab by remember { mutableIntStateOf(initialSubTab ?: 0) }
    LaunchedEffect(initialSubTab) {
        if (initialSubTab != null) {
            subTab = initialSubTab
            onConsumeInitialSubTab()
        }
    }
    var selectedRegion by remember { mutableStateOf("ALL") }
    var multiSelectMode by remember { mutableStateOf(false) }
    var checkedIds by remember { mutableStateOf(setOf<String>()) }
    var throughputWithPreAccel by remember { mutableStateOf(state.settings.preaccelEnabled) }
    var pendingDeleteNode by remember { mutableStateOf<ProxyNodeRecord?>(null) }
    var pendingDeleteRelay by remember { mutableStateOf<PreAccelRelayRecord?>(null) }

    val regions = remember(state.nodes) {
        listOf("ALL") + state.nodes.map { it.regionCode }.distinct().sorted()
    }
    val filteredNodes = remember(state.nodes, selectedRegion) {
        state.nodes.filter { selectedRegion == "ALL" || it.regionCode == selectedRegion }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(palette.background)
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
                    TextButton(onClick = {
                        if (state.speedTestProgress.running) onStopSpeedTest() else onTestAllLatencies()
                    }) {
                        Text(if (state.speedTestProgress.running) "停止" else "测延迟")
                    }
                    TextButton(onClick = {
                        multiSelectMode = !multiSelectMode
                        if (!multiSelectMode) checkedIds = emptySet()
                    }) {
                        Text(if (multiSelectMode) "退出多选" else "测上下行")
                    }
                } else if (subTab == 1) {
                    TextButton(
                        enabled = state.relays.isNotEmpty() || state.speedTestProgress.running,
                        onClick = {
                            if (state.speedTestProgress.running) onStopSpeedTest() else onProbeRelaysLatency()
                        },
                    ) {
                        Text(if (state.speedTestProgress.running) "停止" else "测延迟")
                    }
                }
                IconButton(onClick = onOpenImportSheet) {
                    Icon(CatIcons.Add, contentDescription = "导入与同步", tint = palette.accentStarBlue)
                }
            }
        }

        // 3-way segmented tabs: 全部节点 | 国内提速 | 多选组
        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(14.dp),
            color = palette.surface,
            border = BorderStroke(1.dp, palette.border),
        ) {
            Row(modifier = Modifier.padding(4.dp), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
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
                            color = if (selected) Color.White else palette.textSecondary,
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
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(12.dp),
                color = palette.surfaceElevated,
            ) {
                Column(modifier = Modifier.padding(10.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = "${state.speedTestProgress.modeLabel} ${state.speedTestProgress.completed}/${state.speedTestProgress.total} ${state.speedTestProgress.currentNodeName}",
                            color = palette.textPrimary,
                            fontSize = 12.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f),
                        )
                        TextButton(onClick = onStopSpeedTest) { Text("暂停") }
                    }
                    val progress = if (state.speedTestProgress.total > 0) {
                        state.speedTestProgress.completed.toFloat() / state.speedTestProgress.total.toFloat()
                    } else 0f
                    LinearProgressIndicator(progress = { progress }, modifier = Modifier.fillMaxWidth())
                }
            }
        }

        Spacer(Modifier.height(8.dp))

        when (subTab) {
            0 -> {
                // Region filter chips
                LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    items(regions, key = { it }) { r ->
                        FilterChip(
                            selected = selectedRegion == r,
                            onClick = { selectedRegion = r },
                            label = { Text(if (r == "ALL") "全部 (${state.nodes.size})" else r) },
                        )
                    }
                }

                // Multi-select serial throughput & WSF/IP purity action bar
                if (multiSelectMode) {
                    Spacer(Modifier.height(6.dp))
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(14.dp),
                        color = palette.surface,
                        border = BorderStroke(1.dp, palette.border),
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
                    EmptyPlaceholder("暂无节点，点击右上角「+」扫码同步或导入") {
                        onOpenImportSheet()
                    }
                } else {
                    LazyColumn(
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                        contentPadding = PaddingValues(bottom = 16.dp),
                    ) {
                        items(filteredNodes, key = { it.id }) { node ->
                            val isActive = state.settings.routeMode == RouteMode.SINGLE &&
                                state.settings.activeSingleNodeId == node.id
                            val isChecked = checkedIds.contains(node.id)
                            Surface(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable {
                                        if (multiSelectMode) {
                                            checkedIds = if (isChecked) checkedIds - node.id else checkedIds + node.id
                                        } else {
                                            onSelectSingleNode(node.id)
                                        }
                                    },
                                shape = RoundedCornerShape(14.dp),
                                color = if (isActive) palette.mintSingleBg else palette.surface,
                                border = BorderStroke(
                                    if (isActive) 1.5.dp else 1.dp,
                                    if (isActive) palette.mintSingle else palette.border,
                                ),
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
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                        Spacer(Modifier.height(3.dp))
                                        val speedTag = buildString {
                                            append("${node.protocol.uppercase()} · ${node.regionCode}")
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
                                    }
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
                // Domestic :443 Pre-Acceleration relays
                val enabledRelays = remember(state.relays) { state.relays.filter { it.enabled } }
                val relaySelection = remember(enabledRelays) { NodeFingerprint.selectPhysicalHostRelays(enabledRelays) }
                val primaryRelayIds = remember(relaySelection) {
                    relaySelection.primaryHostRelays.map { it.id }.toSet()
                }
                val hasPinnedRelay = !state.settings.preaccelActiveRelayId.isNullOrBlank() &&
                    enabledRelays.any { it.id == state.settings.preaccelActiveRelayId }
                val multiCloudLbActive = relaySelection.distinctHostCount >= 2 && when (state.settings.preaccelDispatchStrategy) {
                    PreAccelDispatchStrategy.LOAD_BALANCE -> true
                    PreAccelDispatchStrategy.AUTO -> !hasPinnedRelay
                    PreAccelDispatchStrategy.FALLBACK -> false
                }

                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(14.dp),
                    color = palette.surface,
                    border = BorderStroke(1.dp, palette.border),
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
                                Text("国内 204 自动双活", color = palette.textPrimary, fontSize = 14.sp, fontWeight = FontWeight.Medium)
                                Text("优先走 443 通道提速，异常时自动切回直连", color = palette.textSecondary, fontSize = 11.sp)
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
                                    selected = multiCloudLbActive,
                                    onClick = { onSetPreAccelDispatchStrategy(PreAccelDispatchStrategy.AUTO) },
                                    label = { Text("多云均衡 · ${relaySelection.distinctHostCount}云", fontSize = 12.sp) },
                                )
                                FilterChip(
                                    selected = !multiCloudLbActive,
                                    onClick = { onSetPreAccelDispatchStrategy(PreAccelDispatchStrategy.FALLBACK) },
                                    label = { Text("单线主备", fontSize = 12.sp) },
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
                        contentPadding = PaddingValues(bottom = 16.dp),
                    ) {
                        items(state.relays, key = { it.id }) { relay ->
                            val isPinnedPrimary = !multiCloudLbActive && (
                                state.settings.preaccelActiveRelayId == relay.id ||
                                    (state.settings.preaccelActiveRelayId == null && relay == enabledRelays.firstOrNull())
                                )
                            val isLbPrimary = multiCloudLbActive && relay.enabled && primaryRelayIds.contains(relay.id)
                            val isLbSecondary = multiCloudLbActive && relay.enabled && !primaryRelayIds.contains(relay.id)
                            val highlight = isPinnedPrimary || isLbPrimary
                            Surface(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable { onSelectActiveRelay(relay.id) },
                                shape = RoundedCornerShape(14.dp),
                                color = if (highlight) palette.warmGoldGroupBg else palette.surface,
                                border = BorderStroke(
                                    if (highlight) 1.5.dp else 1.dp,
                                    if (highlight) palette.warmGoldGroup else palette.border,
                                ),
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
                // Smart multi-select groups
                if (state.groups.isEmpty()) {
                    EmptyPlaceholder("暂无智能多选组，从桌面端扫码同步即可自动增量合并") {
                        onOpenImportSheet()
                    }
                } else {
                    LazyColumn(
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                        contentPadding = PaddingValues(bottom = 16.dp),
                    ) {
                        items(state.groups, key = { it.id }) { group ->
                            val isActive = state.settings.routeMode == RouteMode.GROUP &&
                                state.settings.activeGroupId == group.id
                            val activeNodeName = group.activeNodeId?.let { aid ->
                                state.nodes.firstOrNull { it.id == aid }?.name
                            } ?: "自动择优"
                            Surface(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable { onSelectGroup(group.id) },
                                shape = RoundedCornerShape(14.dp),
                                color = if (isActive) palette.warmGoldGroupBg else palette.surface,
                                border = BorderStroke(
                                    if (isActive) 1.5.dp else 1.dp,
                                    if (isActive) palette.warmGoldGroup else palette.border,
                                ),
                            ) {
                                Column(modifier = Modifier.padding(14.dp)) {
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
                                        Text(
                                            text = if (isActive) "当前生效" else "${group.memberNodeIds.size} 个成员",
                                            color = if (isActive) palette.warmGoldGroup else palette.textSecondary,
                                            fontSize = 12.sp,
                                        )
                                    }
                                    Spacer(Modifier.height(4.dp))
                                    Text(
                                        text = "活跃节点：$activeNodeName · 模式：${friendlyGroupModeLabel(group.mode)}",
                                        color = palette.textSecondary,
                                        fontSize = 12.sp,
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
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
private fun EmptyPlaceholder(message: String, onAction: () -> Unit) {
    val palette = LocalCatPalette.current
    Box(
        modifier = Modifier.fillMaxSize(),
        contentAlignment = Alignment.Center,
    ) {
        Column(horizontalAlignment = Alignment.CenterHorizontally, modifier = Modifier.padding(24.dp)) {
            Text(message, color = palette.textSecondary, fontSize = 13.sp)
            Spacer(Modifier.height(12.dp))
            OutlinedButton(onClick = onAction, shape = RoundedCornerShape(14.dp)) {
                Text("立即扫码同步 / 导入")
            }
        }
    }
}
