package io.github.jurybu.catcloud.ui

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.jurybu.catcloud.BuildConfig
import io.github.jurybu.catcloud.data.MultiGroupRecord
import io.github.jurybu.catcloud.data.NodeFingerprint
import io.github.jurybu.catcloud.data.PreAccelDispatchStrategy
import io.github.jurybu.catcloud.data.ProxyMode
import io.github.jurybu.catcloud.data.ProxyNodeRecord
import io.github.jurybu.catcloud.data.RouteMode
import io.github.jurybu.catcloud.data.ShareBundleCodec
import io.github.jurybu.catcloud.ui.theme.FloatingNavBarBottomClearance
import io.github.jurybu.catcloud.ui.theme.GlassCard
import io.github.jurybu.catcloud.ui.theme.LocalCatPalette
import io.github.jurybu.catcloud.update.UpdateUiState

@Composable
fun HomeTab(
    state: CatCloudUiState,
    onToggleConnect: () -> Unit,
    onOpenQrScan: () -> Unit,
    onOpenImportSheet: () -> Unit,
    onOpenAppearance: () -> Unit,
    onOpenUpdateDialog: () -> Unit,
    onSelectSingleNode: (String) -> Unit,
    onSelectGroup: (String) -> Unit,
    onSelectNodeInsideGroup: (groupId: String, nodeId: String) -> Unit,
    onSetProxyMode: (ProxyMode) -> Unit,
    onTogglePreAccel: (Boolean) -> Unit,
    onNavigateToRelays: () -> Unit,
    onTestTargetedLatencies: (nodeIds: List<String>, scopeLabel: String) -> Unit,
    onStopSpeedTest: () -> Unit,
) {
    val palette = LocalCatPalette.current
    var showRouteSheet by remember { mutableStateOf(false) }

    val hasAnyNode = remember(state.nodes) { state.nodes.any { it.enabled } }
    val chainOnlyGroupIds = remember(state.groups, state.nodes) {
        ShareBundleCodec.identifyChainOnlyGroupIds(
            groups = state.groups,
            nodes = state.nodes,
            activeGroupId = null,
        )
    }
    val businessGroups = remember(state.groups, chainOnlyGroupIds) {
        state.groups.filterNot { chainOnlyGroupIds.contains(it.id) }
    }
    val activeGroup: MultiGroupRecord? = if (state.settings.routeMode == RouteMode.GROUP && businessGroups.isNotEmpty()) {
        businessGroups.firstOrNull { it.id == state.settings.activeGroupId } ?: businessGroups.firstOrNull()
    } else null
    val isGroupMode = activeGroup != null
    val activeSingleNode: ProxyNodeRecord? = if (!isGroupMode) {
        state.nodes.firstOrNull { it.id == state.settings.activeSingleNodeId }
            ?: NodeFingerprint.pickSmartDefaultNodeId(state.nodes)?.let { smartId ->
                state.nodes.firstOrNull { it.id == smartId }
            }
            ?: state.nodes.firstOrNull()
    } else {
        activeGroup?.activeNodeId?.let { aid -> state.nodes.firstOrNull { it.id == aid } }
            ?: activeGroup?.memberNodeIds?.firstNotNullOfOrNull { id ->
                state.nodes.firstOrNull { it.id == id && it.enabled }
            }
    }

    val routeTitle = when {
        !hasAnyNode -> "尚未导入节点"
        isGroupMode && activeGroup != null -> activeGroup.name
        activeSingleNode != null -> activeSingleNode.name
        else -> "尚未导入节点"
    }
    val routeBadgeText = when {
        !hasAnyNode -> "轻点扫码同步 / 导入"
        isGroupMode -> "智能多选组"
        else -> "单节点直选"
    }
    val routeSubLine = when {
        !hasAnyNode -> null
        isGroupMode && activeSingleNode != null -> "当前成员：${activeSingleNode.name}"
        !isGroupMode && activeSingleNode != null -> {
            val effRegion = RegionMeta.effectiveCodeOf(activeSingleNode)
            "${RegionMeta.flagOf(effRegion)} ${RegionMeta.zhNameOf(effRegion)} · ${activeSingleNode.protocol.uppercase()}"
        }
        else -> null
    }
    val routeAccent = if (isGroupMode && hasAnyNode) palette.warmGoldGroup else palette.mintSingle
    val routeCardTint = if (isGroupMode && hasAnyNode) palette.warmGoldGroupBg else palette.mintSingleBg
    val activeLatency = activeSingleNode?.lastLatencyMs

    val nodeById = remember(state.nodes) { state.nodes.associateBy { it.id } }
    val groupById = remember(state.groups) { state.groups.associateBy { it.id } }
    val activeChainFrontLabel = remember(activeSingleNode, nodeById, groupById) {
        activeSingleNode?.let { resolveChainHopDisplayName(it, nodeById, groupById) }
    }
    val enabledRelays = remember(state.relays) { state.relays.filter { it.enabled } }
    val relaySelection = remember(enabledRelays) { NodeFingerprint.selectPhysicalHostRelays(enabledRelays) }
    val activeRelay = enabledRelays.firstOrNull { it.id == state.settings.preaccelActiveRelayId }
        ?: enabledRelays.firstOrNull()
    val activeChainCapsuleText = remember(activeChainFrontLabel, state.settings.preaccelEnabled, activeRelay) {
        if (activeChainFrontLabel == null) {
            null
        } else if (state.settings.preaccelEnabled && activeRelay != null) {
            "⚡ ${activeRelay.name.take(10)} → $activeChainFrontLabel → 落地"
        } else {
            "🔗 经 $activeChainFrontLabel → 落地"
        }
    }
    val multiCloudLbActive = relaySelection.distinctHostCount >= 2 &&
        state.settings.preaccelDispatchStrategy == PreAccelDispatchStrategy.LOAD_BALANCE
    val preAccelSubtext = when {
        !state.settings.preaccelEnabled -> "已关闭"
        activeRelay == null -> "未配置中转"
        multiCloudLbActive -> "多云均衡 · ${relaySelection.distinctHostCount}云"
        state.settings.preaccelAutoFailover && enabledRelays.size > 1 -> "自动主备 · ${activeRelay.name.take(10)}"
        else -> activeRelay.name.take(12)
    }

    val hasUpdateBadge = state.updateState is UpdateUiState.Available ||
        state.updateState is UpdateUiState.ReadyToInstall

    val isConnected = state.vpnStatus.running
    val ringColor by animateColorAsState(
        targetValue = if (isConnected) palette.mintSingle else palette.accentStarBlue,
        animationSpec = tween(durationMillis = 260),
        label = "powerRing",
    )

    BoxWithConstraints(
        modifier = Modifier
            .fillMaxSize()
            .background(Color.Transparent)
            .statusBarsPadding(),
    ) {
        val minBodyHeight = maxHeight
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = minBodyHeight)
                    .navigationBarsPadding()
                    .padding(bottom = FloatingNavBarBottomClearance),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.SpaceBetween,
            ) {
                Column(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Spacer(Modifier.height(10.dp))

                    // Minimal transparent top header aligned with desktop starlight badge + CatLink polish
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Box(
                                modifier = Modifier
                                    .size(32.dp)
                                    .clip(RoundedCornerShape(10.dp))
                                    .background(
                                        Brush.linearGradient(
                                            colors = listOf(
                                                palette.accentStarBlue.copy(alpha = 0.28f),
                                                palette.warmGoldGroup.copy(alpha = 0.22f),
                                            ),
                                        ),
                                    )
                                    .border(1.dp, palette.glassBorder, RoundedCornerShape(10.dp)),
                                contentAlignment = Alignment.Center,
                            ) {
                                Icon(
                                    imageVector = CatIcons.Sparkles,
                                    contentDescription = null,
                                    tint = palette.warmGoldGroup,
                                    modifier = Modifier.size(17.dp),
                                )
                            }
                            Spacer(Modifier.width(10.dp))
                            Text(
                                text = "猫猫云梯",
                                color = palette.textPrimary,
                                fontSize = 21.sp,
                                fontWeight = FontWeight.Bold,
                            )
                            Spacer(Modifier.width(8.dp))
                            Surface(
                                color = palette.surface.copy(alpha = if (palette.isDark) 0.74f else 0.85f),
                                shape = RoundedCornerShape(8.dp),
                                border = BorderStroke(1.dp, palette.glassBorder),
                            ) {
                                Text(
                                    text = "v${BuildConfig.VERSION_NAME}",
                                    color = palette.textSecondary,
                                    fontSize = 11.sp,
                                    modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp),
                                )
                            }
                            if (hasUpdateBadge) {
                                Spacer(Modifier.width(6.dp))
                                Surface(
                                    modifier = Modifier.clickable(onClick = onOpenUpdateDialog),
                                    color = palette.warmGoldGroup.copy(alpha = 0.22f),
                                    shape = RoundedCornerShape(8.dp),
                                    border = BorderStroke(1.dp, palette.warmGoldGroup.copy(alpha = 0.55f)),
                                ) {
                                    Text(
                                        text = "新版本",
                                        color = palette.warmGoldGroup,
                                        fontSize = 10.sp,
                                        fontWeight = FontWeight.SemiBold,
                                        modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                                    )
                                }
                            }
                        }
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            IconButton(onClick = onOpenAppearance) {
                                Icon(
                                    imageVector = CatIcons.Palette,
                                    contentDescription = "外观与壁纸",
                                    tint = palette.textPrimary,
                                    modifier = Modifier.size(21.dp),
                                )
                            }
                            IconButton(onClick = onOpenQrScan) {
                                Icon(
                                    imageVector = CatIcons.QrScan,
                                    contentDescription = "扫码同步",
                                    tint = palette.textPrimary,
                                    modifier = Modifier.size(21.dp),
                                )
                            }
                        }
                    }

                    Spacer(Modifier.height(16.dp))

                    // Translucent dual-tone current route glass card (Mint = Single, Warm Gold = Smart Multi-Group)
                    GlassCard(
                        modifier = Modifier.fillMaxWidth(),
                        cornerRadius = 20.dp,
                        containerColor = routeCardTint,
                        borderColor = routeAccent.copy(alpha = 0.52f),
                        onClick = {
                            if (!hasAnyNode) {
                                onOpenImportSheet()
                            } else {
                                showRouteSheet = true
                            }
                        },
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 16.dp, vertical = 14.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(10.dp)
                                    .clip(CircleShape)
                                    .background(routeAccent),
                            )
                            Spacer(Modifier.width(12.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = routeBadgeText,
                                    color = routeAccent,
                                    fontSize = 12.sp,
                                    fontWeight = FontWeight.SemiBold,
                                )
                                Spacer(Modifier.height(2.dp))
                                Text(
                                    text = routeTitle,
                                    color = palette.textPrimary,
                                    fontSize = 16.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                if (!routeSubLine.isNullOrBlank()) {
                                    Spacer(Modifier.height(2.dp))
                                    Text(
                                        text = routeSubLine,
                                        color = palette.textSecondary,
                                        fontSize = 11.sp,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                }
                                if (!activeChainCapsuleText.isNullOrBlank()) {
                                    Spacer(Modifier.height(4.dp))
                                    Surface(
                                        shape = RoundedCornerShape(7.dp),
                                        color = palette.accentStarBlue.copy(alpha = 0.14f),
                                        border = BorderStroke(1.dp, palette.accentStarBlue.copy(alpha = 0.30f)),
                                    ) {
                                        Text(
                                            text = activeChainCapsuleText,
                                            color = palette.accentStarBlue,
                                            fontSize = 10.sp,
                                            fontWeight = FontWeight.Medium,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                            modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp),
                                        )
                                    }
                                }
                            }
                            if (activeLatency != null) {
                                Text(
                                    text = "${activeLatency}ms",
                                    color = if (activeLatency < 260) palette.latencyGood else palette.latencyWarn,
                                    fontSize = 13.sp,
                                    fontWeight = FontWeight.SemiBold,
                                )
                                Spacer(Modifier.width(6.dp))
                            }
                            Icon(
                                imageVector = CatIcons.ChevronRight,
                                contentDescription = if (!hasAnyNode) "导入节点" else "切换路线",
                                tint = palette.textSecondary,
                                modifier = Modifier.size(18.dp),
                            )
                        }
                    }
                }

                // Central starlight circular connect halo button
                Column(
                    modifier = Modifier.padding(vertical = 22.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Box(
                        contentAlignment = Alignment.Center,
                        modifier = Modifier
                            .size(188.dp)
                            .clip(CircleShape)
                            .background(
                                Brush.radialGradient(
                                    colors = listOf(
                                        ringColor.copy(alpha = if (isConnected) 0.24f else 0.14f),
                                        ringColor.copy(alpha = 0.04f),
                                        Color.Transparent,
                                    ),
                                ),
                            ),
                    ) {
                        Box(
                            contentAlignment = Alignment.Center,
                            modifier = Modifier
                                .size(158.dp)
                                .clip(CircleShape)
                                .background(palette.surface.copy(alpha = if (palette.isDark) 0.62f else 0.80f))
                                .border(
                                    width = 2.5.dp,
                                    brush = Brush.sweepGradient(
                                        colors = listOf(
                                            ringColor,
                                            if (isConnected) palette.accentStarBlue else palette.warmGoldGroup.copy(alpha = 0.78f),
                                            ringColor.copy(alpha = 0.75f),
                                            ringColor,
                                        ),
                                    ),
                                    shape = CircleShape,
                                )
                                .clickable(enabled = !state.busy) { onToggleConnect() },
                        ) {
                            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                                Icon(
                                    imageVector = CatIcons.Power,
                                    contentDescription = if (isConnected) "断开连接" else "开始连接",
                                    tint = ringColor,
                                    modifier = Modifier.size(46.dp),
                                )
                                Spacer(Modifier.height(8.dp))
                                Text(
                                    text = when {
                                        state.busy -> "处理中…"
                                        isConnected -> "已连接"
                                        else -> "轻点连接"
                                    },
                                    color = palette.textPrimary,
                                    fontSize = 15.sp,
                                    fontWeight = FontWeight.SemiBold,
                                )
                            }
                        }
                    }

                    Spacer(Modifier.height(10.dp))

                    val modeLabel = if (state.settings.proxyMode == ProxyMode.RULE) "智能分流" else "全局代理"
                    Surface(
                        shape = RoundedCornerShape(999.dp),
                        color = palette.surface.copy(alpha = if (palette.isDark) 0.56f else 0.74f),
                        border = BorderStroke(1.dp, palette.glassBorder),
                    ) {
                        Text(
                            text = if (isConnected) "已连接 · $modeLabel" else "未连接 · 零后台耗电",
                            color = palette.textSecondary,
                            fontSize = 12.sp,
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 4.dp),
                        )
                    }
                }

                // Bottom glass capsules: Routing mode + Domestic :443 Pre-Acceleration
                Column(modifier = Modifier.fillMaxWidth()) {
                    GlassCard(
                        modifier = Modifier.fillMaxWidth(),
                        cornerRadius = 16.dp,
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(4.dp),
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            ModePillItem(
                                label = "智能分流",
                                selected = state.settings.proxyMode == ProxyMode.RULE,
                                modifier = Modifier.weight(1f),
                                onClick = { onSetProxyMode(ProxyMode.RULE) },
                            )
                            ModePillItem(
                                label = "全局代理",
                                selected = state.settings.proxyMode == ProxyMode.GLOBAL,
                                modifier = Modifier.weight(1f),
                                onClick = { onSetProxyMode(ProxyMode.GLOBAL) },
                            )
                        }
                    }

                    Spacer(Modifier.height(12.dp))

                    GlassCard(
                        modifier = Modifier.fillMaxWidth(),
                        cornerRadius = 18.dp,
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 16.dp, vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Row(
                                modifier = Modifier
                                    .weight(1f)
                                    .clickable { onNavigateToRelays() },
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Icon(
                                    imageVector = CatIcons.Bolt,
                                    contentDescription = null,
                                    tint = if (state.settings.preaccelEnabled) palette.warmGoldGroup else palette.textSecondary,
                                    modifier = Modifier.size(20.dp),
                                )
                                Spacer(Modifier.width(10.dp))
                                Column {
                                    Text(
                                        text = "国内提速",
                                        color = palette.textPrimary,
                                        fontSize = 15.sp,
                                        fontWeight = FontWeight.Medium,
                                    )
                                    Text(
                                        text = preAccelSubtext,
                                        color = palette.textSecondary,
                                        fontSize = 12.sp,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                }
                            }
                            Switch(
                                checked = state.settings.preaccelEnabled,
                                onCheckedChange = onTogglePreAccel,
                            )
                        }
                    }

                    Spacer(Modifier.height(12.dp))
                }
            }
        }
    }

    if (showRouteSheet) {
        RoutePickerBottomSheet(
            state = state,
            onDismiss = { showRouteSheet = false },
            onSelectSingleNode = onSelectSingleNode,
            onSelectGroup = onSelectGroup,
            onSelectNodeInsideGroup = onSelectNodeInsideGroup,
            onTestTargetedLatencies = onTestTargetedLatencies,
            onStopSpeedTest = onStopSpeedTest,
            onOpenImportSheet = {
                showRouteSheet = false
                onOpenImportSheet()
            },
        )
    }
}

@Composable
private fun ModePillItem(
    label: String,
    selected: Boolean,
    modifier: Modifier = Modifier,
    onClick: () -> Unit,
) {
    val palette = LocalCatPalette.current
    val selectedText = if (palette.isDark) Color(0xFF0A1320) else Color.White
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(12.dp))
            .background(if (selected) palette.accentStarBlue else Color.Transparent)
            .clickable { onClick() }
            .padding(vertical = 11.dp),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            text = label,
            color = if (selected) selectedText else palette.textSecondary,
            fontSize = 14.sp,
            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal,
        )
    }
}

internal fun resolveChainHopDisplayName(
    node: ProxyNodeRecord,
    nodeById: Map<String, ProxyNodeRecord>,
    groupById: Map<String, MultiGroupRecord>,
): String? {
    node.parsedChainDialerGroupId()?.let { gid ->
        return groupById[gid]?.name?.trim()?.ifEmpty { gid } ?: gid
    }
    node.parsedChainDialerNodeId()?.let { nid ->
        return nodeById[nid]?.name?.trim()?.ifEmpty { nid } ?: nid
    }
    return node.legacyRawDialerProxy()
}
