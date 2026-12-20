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
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.lazy.grid.items
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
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
import io.github.jurybu.catcloud.data.ProxyNodeRecord
import io.github.jurybu.catcloud.data.RouteMode
import io.github.jurybu.catcloud.data.ShareBundleCodec
import io.github.jurybu.catcloud.ui.theme.LocalCatPalette

private const val QUICK_REGION_CHIP_LIMIT = 6

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun RoutePickerBottomSheet(
    state: CatCloudUiState,
    onDismiss: () -> Unit,
    onSelectSingleNode: (String) -> Unit,
    onSelectGroup: (String) -> Unit,
    onSelectNodeInsideGroup: (groupId: String, nodeId: String) -> Unit,
    onTestTargetedLatencies: (nodeIds: List<String>, scopeLabel: String) -> Unit,
    onStopSpeedTest: () -> Unit,
    onOpenImportSheet: () -> Unit,
) {
    val palette = LocalCatPalette.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)

    val hasGroups = state.groups.isNotEmpty()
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
    val orderedGroups = remember(state.groups, effectiveActiveGroupId, chainOnlyGroupIds) {
        val activeId = effectiveActiveGroupId?.takeUnless { chainOnlyGroupIds.contains(it) }
        val active = if (activeId.isNullOrBlank()) emptyList() else state.groups.filter { it.id == activeId }
        val businessRest = state.groups.filter { it.id != activeId && !chainOnlyGroupIds.contains(it.id) }
        val chainPools = state.groups.filter { it.id != activeId && chainOnlyGroupIds.contains(it.id) }
        active + businessRest + chainPools
    }

    var pickerTab by remember {
        mutableIntStateOf(
            if (state.settings.routeMode == RouteMode.GROUP && hasGroups) 0 else 1,
        )
    }
    var viewingGroupId by remember(orderedGroups, effectiveActiveGroupId) {
        mutableStateOf(
            orderedGroups.firstOrNull { it.id == effectiveActiveGroupId }?.id
                ?: orderedGroups.firstOrNull()?.id,
        )
    }
    LaunchedEffect(orderedGroups) {
        if (orderedGroups.isEmpty()) {
            pickerTab = 1
            viewingGroupId = null
        } else if (viewingGroupId == null || orderedGroups.none { it.id == viewingGroupId }) {
            viewingGroupId = orderedGroups.first().id
        }
    }

    var selectedRegion by remember { mutableStateOf(RegionMeta.ALL_CODE) }
    var searchQuery by remember { mutableStateOf("") }
    var showAllRegionsDialog by remember { mutableStateOf(false) }

    val enabledNodes = remember(state.nodes) {
        state.nodes.filter { it.enabled }
    }
    val nodeById = remember(state.nodes) {
        state.nodes.associateBy { it.id }
    }
    val groupById = remember(state.groups) {
        state.groups.associateBy { it.id }
    }
    val regionBuckets = remember(enabledNodes) {
        RegionMeta.buildBuckets(enabledNodes, enabledOnly = true)
    }
    val quickBuckets = remember(regionBuckets, selectedRegion) {
        val top = regionBuckets.take(QUICK_REGION_CHIP_LIMIT)
        if (selectedRegion == RegionMeta.ALL_CODE || top.any { it.code == selectedRegion }) {
            top
        } else {
            val chosen = regionBuckets.firstOrNull { it.code == selectedRegion }
            if (chosen != null) listOf(chosen) + top.take(QUICK_REGION_CHIP_LIMIT - 1) else top
        }
    }

    val filteredSingleNodes = remember(enabledNodes, selectedRegion, searchQuery) {
        RegionMeta.filterNodes(
            nodes = enabledNodes,
            selectedRegion = selectedRegion,
            searchQuery = searchQuery,
            enabledOnly = true,
        ).sortedWith(
            compareBy<ProxyNodeRecord> { if (NodeFingerprint.isInfoProxyNode(it)) 1 else 0 }
                .thenBy { it.lastLatencyMs ?: Int.MAX_VALUE },
        )
    }

    val viewingGroup: MultiGroupRecord? = remember(orderedGroups, viewingGroupId) {
        orderedGroups.firstOrNull { it.id == viewingGroupId } ?: orderedGroups.firstOrNull()
    }
    val viewingGroupMembers = remember(viewingGroup, nodeById) {
        if (viewingGroup == null) {
            emptyList()
        } else {
            viewingGroup.memberNodeIds
                .distinct()
                .mapNotNull { id -> nodeById[id]?.takeIf { it.enabled } }
        }
    }

    val singleScopeLabel = remember(selectedRegion, searchQuery) {
        when {
            searchQuery.isNotBlank() -> "测筛选延迟"
            selectedRegion == RegionMeta.ALL_CODE -> "测全部延迟"
            else -> "测${RegionMeta.zhNameOf(selectedRegion)}延迟"
        }
    }
    val singleActionButtonLabel = remember(selectedRegion, searchQuery, filteredSingleNodes.size) {
        when {
            searchQuery.isNotBlank() -> "测筛选延迟 (${filteredSingleNodes.size})"
            selectedRegion == RegionMeta.ALL_CODE -> "测全部延迟 (${filteredSingleNodes.size})"
            else -> "测本区延迟 (${filteredSingleNodes.size})"
        }
    }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = palette.surface.copy(alpha = if (palette.isDark) 0.96f else 0.98f),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .navigationBarsPadding()
                .padding(horizontal = 16.dp)
                .padding(bottom = 16.dp),
        ) {
            // Sheet Header
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "选择路线",
                        color = palette.textPrimary,
                        fontSize = 18.sp,
                        fontWeight = FontWeight.Bold,
                    )
                    Text(
                        text = if (pickerTab == 0 && hasGroups) {
                            "多选组与单节点分区展示，组内成员可直切"
                        } else {
                            "按热门地区或搜索筛选，仅测当前目标延迟"
                        },
                        color = palette.textSecondary,
                        fontSize = 11.sp,
                    )
                }
                IconButton(onClick = onDismiss) {
                    Icon(
                        imageVector = CatIcons.Close,
                        contentDescription = "关闭",
                        tint = palette.textSecondary,
                        modifier = Modifier.size(18.dp),
                    )
                }
            }

            Spacer(Modifier.height(10.dp))

            // Mode Segmented Switch: 智能多选组 | 单节点直选
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(14.dp),
                color = palette.surfaceElevated,
                border = BorderStroke(1.dp, palette.border),
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(4.dp),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    RouteModeTabPill(
                        label = if (hasGroups) "智能多选组 (${orderedGroups.size})" else "智能多选组 (0)",
                        selected = pickerTab == 0,
                        accent = palette.warmGoldGroup,
                        isDark = palette.isDark,
                        modifier = Modifier.weight(1f),
                        onClick = { pickerTab = 0 },
                    )
                    RouteModeTabPill(
                        label = "单节点直选 (${enabledNodes.size})",
                        selected = pickerTab == 1,
                        accent = palette.mintSingle,
                        isDark = palette.isDark,
                        modifier = Modifier.weight(1f),
                        onClick = { pickerTab = 1 },
                    )
                }
            }

            // Live speed test progress banner inside sheet
            if (state.speedTestProgress.running) {
                Spacer(Modifier.height(8.dp))
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(12.dp),
                    color = palette.surfaceElevated,
                    border = BorderStroke(1.dp, palette.accentStarBlue.copy(alpha = 0.35f)),
                ) {
                    Column(modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp)) {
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
                            TextButton(
                                onClick = onStopSpeedTest,
                                contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp),
                            ) {
                                Text("停止", color = palette.danger, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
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
                                .height(4.dp)
                                .clip(CircleShape),
                            color = palette.accentStarBlue,
                            trackColor = palette.border,
                        )
                    }
                }
            }

            Spacer(Modifier.height(10.dp))

            if (pickerTab == 0) {
                // -------- Tab 0: Smart Multi-Select Groups --------
                if (orderedGroups.isEmpty()) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(220.dp),
                        contentAlignment = Alignment.Center,
                    ) {
                        Column(horizontalAlignment = Alignment.CenterHorizontally) {
                            Text("暂无智能多选组", color = palette.textPrimary, fontSize = 14.sp, fontWeight = FontWeight.Medium)
                            Spacer(Modifier.height(4.dp))
                            Text(
                                "从电脑端扫码同步即可自动导入多选组，或切到右侧「单节点直选」",
                                color = palette.textSecondary,
                                fontSize = 12.sp,
                            )
                            Spacer(Modifier.height(12.dp))
                            OutlinedButton(onClick = onOpenImportSheet, shape = RoundedCornerShape(12.dp)) {
                                Text("扫码同步 / 导入")
                            }
                        }
                    }
                } else {
                    // Horizontal group selector strip (active group pinned first)
                    LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        items(orderedGroups, key = { it.id }) { g ->
                            val isViewing = viewingGroup?.id == g.id
                            val isSystemActive = !chainOnlyGroupIds.contains(g.id) &&
                                state.settings.routeMode == RouteMode.GROUP &&
                                state.settings.activeGroupId == g.id
                            val labelPrefix = if (isSystemActive) "● " else ""
                            FilterChip(
                                selected = isViewing,
                                onClick = { viewingGroupId = g.id },
                                label = {
                                    Text(
                                        text = "$labelPrefix${g.name} (${g.memberNodeIds.size})",
                                        fontSize = 12.sp,
                                        maxLines = 1,
                                    )
                                },
                            )
                        }
                    }

                    Spacer(Modifier.height(8.dp))

                    viewingGroup?.let { group ->
                        val isChainPool = chainOnlyGroupIds.contains(group.id)
                        val isGroupActive = !isChainPool && state.settings.routeMode == RouteMode.GROUP &&
                            state.settings.activeGroupId == group.id
                        val isLbGroup = group.mode.trim().lowercase().startsWith("load_balance")

                        // Group status + targeted group latency test bar
                        Surface(
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(14.dp),
                            color = if (isGroupActive) palette.warmGoldGroupBg else palette.surfaceElevated,
                            border = BorderStroke(
                                width = 1.dp,
                                color = if (isGroupActive) palette.warmGoldGroup.copy(alpha = 0.55f) else palette.border,
                            ),
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 12.dp, vertical = 10.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Row(
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                                    ) {
                                        Text(
                                            text = group.name,
                                            color = palette.textPrimary,
                                            fontSize = 14.sp,
                                            fontWeight = FontWeight.SemiBold,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                            modifier = Modifier.weight(1f, fill = false),
                                        )
                                        Surface(
                                            shape = RoundedCornerShape(6.dp),
                                            color = (if (isChainPool) palette.accentStarBlue else palette.warmGoldGroup).copy(alpha = 0.16f),
                                        ) {
                                            Text(
                                                text = if (isChainPool) "前置池" else friendlyRouteGroupMode(group.mode),
                                                color = if (isChainPool) palette.accentStarBlue else palette.warmGoldGroup,
                                                fontSize = 10.sp,
                                                fontWeight = FontWeight.SemiBold,
                                                modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                                            )
                                        }
                                    }
                                    Spacer(Modifier.height(2.dp))
                                    Text(
                                        text = when {
                                            isChainPool && isLbGroup -> "链式前置均衡池 · 由均衡策略自动分发全部 ${viewingGroupMembers.size} 个成员，无需手动固定"
                                            isChainPool -> "链式前置接力池 · 轻点下方成员可直切前置节点"
                                            isLbGroup -> "均衡分担组自动分发全部 ${viewingGroupMembers.size} 个成员"
                                            isGroupActive -> "当前生效中 · 轻点下方成员可直切组内节点"
                                            else -> "仅展示本组 ${viewingGroupMembers.size} 个成员 · 点成员自动启用本组"
                                        },
                                        color = palette.textSecondary,
                                        fontSize = 11.sp,
                                        maxLines = 2,
                                    )
                                }
                                Spacer(Modifier.width(6.dp))
                                Column(horizontalAlignment = Alignment.End) {
                                    if (!isGroupActive && !isChainPool) {
                                        TextButton(
                                            onClick = {
                                                onSelectGroup(group.id)
                                                onDismiss()
                                            },
                                            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp),
                                        ) {
                                            Text(
                                                text = "启用本组",
                                                color = palette.warmGoldGroup,
                                                fontSize = 12.sp,
                                                fontWeight = FontWeight.SemiBold,
                                            )
                                        }
                                    }
                                    TextButton(
                                        enabled = viewingGroupMembers.isNotEmpty() || state.speedTestProgress.running,
                                        onClick = {
                                            if (state.speedTestProgress.running) {
                                                onStopSpeedTest()
                                            } else {
                                                onTestTargetedLatencies(
                                                    viewingGroupMembers.map { it.id },
                                                    "测本组延迟",
                                                )
                                            }
                                        },
                                        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp),
                                    ) {
                                        Icon(
                                            imageVector = CatIcons.Speed,
                                            contentDescription = null,
                                            tint = if (state.speedTestProgress.running) palette.danger else palette.accentStarBlue,
                                            modifier = Modifier.size(14.dp),
                                        )
                                        Spacer(Modifier.width(4.dp))
                                        Text(
                                            text = if (state.speedTestProgress.running) {
                                                "停止"
                                            } else {
                                                "测本组延迟 (${viewingGroupMembers.size})"
                                            },
                                            color = if (state.speedTestProgress.running) palette.danger else palette.accentStarBlue,
                                            fontSize = 12.sp,
                                            fontWeight = FontWeight.Medium,
                                        )
                                    }
                                }
                            }
                        }

                        Spacer(Modifier.height(10.dp))

                        if (viewingGroupMembers.isEmpty()) {
                            Box(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(180.dp),
                                contentAlignment = Alignment.Center,
                            ) {
                                Text(
                                    text = "当前多选组暂无可用成员节点",
                                    color = palette.textSecondary,
                                    fontSize = 13.sp,
                                )
                            }
                        } else {
                            LazyVerticalGrid(
                                columns = GridCells.Fixed(2),
                                horizontalArrangement = Arrangement.spacedBy(10.dp),
                                verticalArrangement = Arrangement.spacedBy(10.dp),
                                contentPadding = PaddingValues(bottom = 12.dp),
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(330.dp),
                            ) {
                                items(viewingGroupMembers, key = { it.id }) { node ->
                                    val isMemberActive = !isLbGroup && (isGroupActive || isChainPool) && (
                                        group.activeNodeId == node.id ||
                                            (group.activeNodeId.isNullOrBlank() && node == viewingGroupMembers.firstOrNull())
                                        )
                                    val canClickMember = !(isChainPool && isLbGroup)
                                    RouteNodeCard(
                                        node = node,
                                        chainFrontLabel = resolveChainHopDisplayName(node, nodeById, groupById),
                                        selected = isMemberActive,
                                        accentColor = if (isChainPool) palette.accentStarBlue else palette.warmGoldGroup,
                                        selectedBg = if (isChainPool) palette.accentStarBlue.copy(alpha = 0.12f) else palette.warmGoldGroupBg,
                                        enabled = canClickMember,
                                        onClick = {
                                            if (canClickMember) {
                                                if (isLbGroup && !isChainPool) {
                                                    onSelectGroup(group.id)
                                                } else {
                                                    onSelectNodeInsideGroup(group.id, node.id)
                                                }
                                                onDismiss()
                                            }
                                        },
                                    )
                                }
                            }
                        }
                    }
                }
            } else {
                // -------- Tab 1: Single Node Direct Selection --------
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

                // Popular-first Chinese flag region chips + "全部地区" popup trigger
                LazyRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    item(key = RegionMeta.ALL_CODE) {
                        FilterChip(
                            selected = selectedRegion == RegionMeta.ALL_CODE,
                            onClick = { selectedRegion = RegionMeta.ALL_CODE },
                            label = { Text("🌐 全部 (${enabledNodes.size})", fontSize = 12.sp) },
                        )
                    }
                    items(quickBuckets, key = { it.code }) { bucket ->
                        FilterChip(
                            selected = selectedRegion == bucket.code,
                            onClick = { selectedRegion = bucket.code },
                            label = { Text(bucket.chipLabel, fontSize = 12.sp) },
                        )
                    }
                    if (regionBuckets.size > QUICK_REGION_CHIP_LIMIT) {
                        item(key = "__ALL_REGIONS_POPUP__") {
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

                Spacer(Modifier.height(6.dp))

                // Scoped latency action bar
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = "当前匹配 ${filteredSingleNodes.size} 个可用节点",
                        color = palette.textSecondary,
                        fontSize = 12.sp,
                    )
                    TextButton(
                        enabled = filteredSingleNodes.isNotEmpty() || state.speedTestProgress.running,
                        onClick = {
                            if (state.speedTestProgress.running) {
                                onStopSpeedTest()
                            } else {
                                onTestTargetedLatencies(
                                    filteredSingleNodes.map { it.id },
                                    singleScopeLabel,
                                )
                            }
                        },
                        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp),
                    ) {
                        Icon(
                            imageVector = CatIcons.Speed,
                            contentDescription = null,
                            tint = if (state.speedTestProgress.running) palette.danger else palette.accentStarBlue,
                            modifier = Modifier.size(15.dp),
                        )
                        Spacer(Modifier.width(4.dp))
                        Text(
                            text = if (state.speedTestProgress.running) "停止测速" else singleActionButtonLabel,
                            color = if (state.speedTestProgress.running) palette.danger else palette.accentStarBlue,
                            fontSize = 12.sp,
                            fontWeight = FontWeight.SemiBold,
                        )
                    }
                }

                if (filteredSingleNodes.isEmpty()) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(210.dp),
                        contentAlignment = Alignment.Center,
                    ) {
                        Column(horizontalAlignment = Alignment.CenterHorizontally) {
                            Text(
                                text = if (enabledNodes.isEmpty()) "暂无可选节点" else "当前筛选条件下没有匹配节点",
                                color = palette.textSecondary,
                                fontSize = 13.sp,
                            )
                            Spacer(Modifier.height(10.dp))
                            if (enabledNodes.isEmpty()) {
                                OutlinedButton(onClick = onOpenImportSheet, shape = RoundedCornerShape(14.dp)) {
                                    Text("立即扫码同步 / 导入")
                                }
                            } else {
                                OutlinedButton(
                                    onClick = {
                                        selectedRegion = RegionMeta.ALL_CODE
                                        searchQuery = ""
                                    },
                                    shape = RoundedCornerShape(14.dp),
                                ) {
                                    Text("重置筛选条件")
                                }
                            }
                        }
                    }
                } else {
                    LazyVerticalGrid(
                        columns = GridCells.Fixed(2),
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                        contentPadding = PaddingValues(bottom = 12.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(310.dp),
                    ) {
                        items(filteredSingleNodes, key = { it.id }) { node ->
                            val selected = state.settings.routeMode == RouteMode.SINGLE &&
                                state.settings.activeSingleNodeId == node.id
                            RouteNodeCard(
                                node = node,
                                chainFrontLabel = resolveChainHopDisplayName(node, nodeById, groupById),
                                selected = selected,
                                accentColor = palette.mintSingle,
                                selectedBg = palette.mintSingleBg,
                                onClick = {
                                    onSelectSingleNode(node.id)
                                    onDismiss()
                                },
                            )
                        }
                    }
                }
            }
        }
    }

    if (showAllRegionsDialog) {
        AllRegionsPickerDialog(
            buckets = regionBuckets,
            totalEnabledCount = enabledNodes.size,
            selectedRegion = selectedRegion,
            onSelectRegion = { code ->
                selectedRegion = code
                showAllRegionsDialog = false
            },
            onDismiss = { showAllRegionsDialog = false },
        )
    }
}

@Composable
fun AllRegionsPickerDialog(
    buckets: List<RegionBucket>,
    totalEnabledCount: Int,
    selectedRegion: String,
    onSelectRegion: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    val palette = LocalCatPalette.current
    var regionFilter by remember { mutableStateOf("") }
    val filteredBuckets = remember(buckets, regionFilter) {
        val q = regionFilter.trim().lowercase()
        if (q.isEmpty()) {
            buckets
        } else {
            buckets.filter { b ->
                b.zhName.lowercase().contains(q) || b.code.lowercase().contains(q)
            }
        }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = palette.surface,
        title = {
            Text(
                text = "选择地区 (${buckets.size})",
                color = palette.textPrimary,
                fontSize = 17.sp,
                fontWeight = FontWeight.Bold,
            )
        },
        text = {
            Column(modifier = Modifier.fillMaxWidth()) {
                OutlinedTextField(
                    value = regionFilter,
                    onValueChange = { regionFilter = it },
                    placeholder = { Text("输入中文地区名或缩写（如 日本 / TW）", fontSize = 12.sp) },
                    leadingIcon = {
                        Icon(
                            imageVector = CatIcons.Search,
                            contentDescription = null,
                            tint = palette.textSecondary,
                            modifier = Modifier.size(16.dp),
                        )
                    },
                    singleLine = true,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(10.dp))
                LazyVerticalGrid(
                    columns = GridCells.Fixed(2),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 320.dp),
                ) {
                    if (regionFilter.isBlank()) {
                        item(key = RegionMeta.ALL_CODE) {
                            val selected = selectedRegion == RegionMeta.ALL_CODE
                            Surface(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable { onSelectRegion(RegionMeta.ALL_CODE) },
                                shape = RoundedCornerShape(12.dp),
                                color = if (selected) palette.mintSingleBg else palette.surfaceElevated,
                                border = BorderStroke(
                                    width = if (selected) 1.5.dp else 1.dp,
                                    color = if (selected) palette.mintSingle else palette.border,
                                ),
                            ) {
                                Row(
                                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 9.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                ) {
                                    Text(
                                        text = "🌐 全部地区",
                                        color = palette.textPrimary,
                                        fontSize = 13.sp,
                                        fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                        modifier = Modifier.weight(1f),
                                    )
                                    Text(
                                        text = "$totalEnabledCount",
                                        color = if (selected) palette.mintSingle else palette.textSecondary,
                                        fontSize = 12.sp,
                                        fontWeight = FontWeight.SemiBold,
                                    )
                                }
                            }
                        }
                    }
                    items(filteredBuckets, key = { it.code }) { bucket ->
                        val selected = selectedRegion == bucket.code
                        Surface(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { onSelectRegion(bucket.code) },
                            shape = RoundedCornerShape(12.dp),
                            color = if (selected) palette.mintSingleBg else palette.surfaceElevated,
                            border = BorderStroke(
                                width = if (selected) 1.5.dp else 1.dp,
                                color = if (selected) palette.mintSingle else palette.border,
                            ),
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 9.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Text(
                                    text = bucket.compactLabel,
                                    color = palette.textPrimary,
                                    fontSize = 13.sp,
                                    fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.weight(1f),
                                )
                                Spacer(Modifier.width(4.dp))
                                Text(
                                    text = "${bucket.count}",
                                    color = if (selected) palette.mintSingle else palette.textSecondary,
                                    fontSize = 12.sp,
                                    fontWeight = FontWeight.SemiBold,
                                )
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) {
                Text("关闭")
            }
        },
    )
}

@Composable
private fun RouteModeTabPill(
    label: String,
    selected: Boolean,
    accent: Color,
    isDark: Boolean,
    modifier: Modifier = Modifier,
    onClick: () -> Unit,
) {
    val palette = LocalCatPalette.current
    val selectedTextColor = if (isDark) Color(0xFF0A1320) else Color.White
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(10.dp))
            .background(if (selected) accent else Color.Transparent)
            .clickable(onClick = onClick)
            .padding(vertical = 9.dp, horizontal = 6.dp),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            text = label,
            color = if (selected) selectedTextColor else palette.textSecondary,
            fontSize = 13.sp,
            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

@Composable
private fun RouteNodeCard(
    node: ProxyNodeRecord,
    chainFrontLabel: String? = null,
    selected: Boolean,
    accentColor: Color,
    selectedBg: Color,
    enabled: Boolean = true,
    onClick: () -> Unit,
) {
    val palette = LocalCatPalette.current
    val effRegion = RegionMeta.effectiveCodeOf(node)
    val flag = RegionMeta.flagOf(effRegion)
    val regionName = RegionMeta.zhNameOf(effRegion)
    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(enabled = enabled, onClick = onClick),
        shape = RoundedCornerShape(15.dp),
        color = if (selected) selectedBg else palette.surfaceElevated,
        border = BorderStroke(
            width = if (selected) 1.5.dp else 1.dp,
            color = if (selected) accentColor else palette.border,
        ),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 10.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.Top,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Text(
                    text = node.name,
                    color = palette.textPrimary,
                    fontSize = 13.sp,
                    fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                    maxLines = 2,
                    lineHeight = 17.sp,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                if (selected) {
                    Spacer(Modifier.width(4.dp))
                    Icon(
                        imageVector = CatIcons.Check,
                        contentDescription = "已选中",
                        tint = accentColor,
                        modifier = Modifier.size(15.dp),
                    )
                }
            }
            if (!chainFrontLabel.isNullOrBlank()) {
                Spacer(Modifier.height(4.dp))
                Text(
                    text = "🔗 经 $chainFrontLabel",
                    color = palette.accentStarBlue,
                    fontSize = 10.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            Spacer(Modifier.height(7.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = "$flag $regionName · ${node.protocol.uppercase()}",
                    color = palette.textSecondary,
                    fontSize = 10.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                Spacer(Modifier.width(4.dp))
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
            }
        }
    }
}

private fun friendlyRouteGroupMode(mode: String): String = when (mode.trim().lowercase()) {
    "sticky_best" -> "优选稳态"
    "conditional_pool" -> "条件轮换"
    "load_balance", "load_balance_consistent_hash", "load_balance_round_robin" -> "均衡分担"
    else -> "智能优选"
}
