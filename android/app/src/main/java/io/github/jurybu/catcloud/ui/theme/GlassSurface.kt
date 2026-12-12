package io.github.jurybu.catcloud.ui.theme

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

val FloatingNavBarBottomClearance = 104.dp

@Immutable
data class CatGlassSettings(
    val cardGlassAlpha: Float = 0.78f,
    val navGlassAlpha: Float = 0.84f,
    val hasWallpaper: Boolean = true,
)

val LocalCatGlassSettings = staticCompositionLocalOf { CatGlassSettings() }

/**
 * Translucent velvet glass card container with subtle top specular sheen.
 * Avoids per-card backdrop blur passes so 120Hz scrolling stays zero-jank on all API levels.
 */
@Composable
fun GlassCard(
    modifier: Modifier = Modifier,
    cornerRadius: Dp = 18.dp,
    alphaOverride: Float? = null,
    containerColor: Color? = null,
    borderColor: Color? = null,
    borderWidth: Dp = 1.dp,
    onClick: (() -> Unit)? = null,
    content: @Composable ColumnScope.() -> Unit,
) {
    val palette = LocalCatPalette.current
    val glass = LocalCatGlassSettings.current
    val shape = RoundedCornerShape(cornerRadius)
    val effectiveAlpha = when {
        alphaOverride != null -> alphaOverride.coerceIn(0f, 1f)
        glass.hasWallpaper -> glass.cardGlassAlpha.coerceIn(0.55f, 0.98f)
        else -> maxOf(glass.cardGlassAlpha, 0.95f).coerceIn(0.55f, 1f)
    }
    val baseColor = (containerColor ?: palette.surface).copy(alpha = effectiveAlpha)
    val resolvedBorder = borderColor ?: if (glass.hasWallpaper) palette.glassBorder else palette.border
    val borderStroke = if (borderWidth > 0.dp) BorderStroke(borderWidth, resolvedBorder) else null
    val sheenBrush = Brush.verticalGradient(
        colors = listOf(
            if (glass.hasWallpaper) palette.glassHighlight else palette.glassHighlight.copy(alpha = 0.35f),
            Color.Transparent,
        ),
    )

    val cardBody: @Composable () -> Unit = {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .background(sheenBrush),
        ) {
            Column(
                modifier = Modifier.fillMaxWidth(),
                content = content,
            )
        }
    }

    if (onClick != null) {
        Surface(
            onClick = onClick,
            modifier = modifier,
            shape = shape,
            color = baseColor,
            contentColor = palette.textPrimary,
            border = borderStroke,
            content = cardBody,
        )
    } else {
        Surface(
            modifier = modifier,
            shape = shape,
            color = baseColor,
            contentColor = palette.textPrimary,
            border = borderStroke,
            content = cardBody,
        )
    }
}

@Immutable
data class FloatingNavItem(
    val label: String,
    val icon: ImageVector,
    val badgeDot: Boolean = false,
)

/**
 * Floating translucent pill bottom navigation bar with active capsule tint,
 * crisp icon/label legibility, optional notification dot, and safe navigation-bar padding.
 */
@Composable
fun FloatingGlassNavBar(
    items: List<FloatingNavItem>,
    selectedIndex: Int,
    onSelect: (Int) -> Unit,
    modifier: Modifier = Modifier,
) {
    if (items.isEmpty()) return
    val palette = LocalCatPalette.current
    val glass = LocalCatGlassSettings.current
    val navAlpha = if (glass.hasWallpaper) {
        glass.navGlassAlpha.coerceIn(0.65f, 0.98f)
    } else {
        maxOf(glass.navGlassAlpha, 0.95f).coerceIn(0.65f, 1f)
    }
    val pillShape = RoundedCornerShape(30.dp)
    val borderColor = if (glass.hasWallpaper) palette.glassBorder else palette.border
    val sheenBrush = Brush.verticalGradient(
        colors = listOf(
            palette.glassHighlight,
            Color.Transparent,
        ),
    )

    Box(
        modifier = modifier
            .fillMaxWidth()
            .navigationBarsPadding()
            .padding(horizontal = 16.dp, vertical = 10.dp),
        contentAlignment = Alignment.Center,
    ) {
        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = pillShape,
            color = palette.pillNavSurface.copy(alpha = navAlpha),
            contentColor = palette.textPrimary,
            border = BorderStroke(1.dp, borderColor),
            shadowElevation = if (palette.isDark) 10.dp else 8.dp,
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(sheenBrush)
                    .padding(horizontal = 6.dp, vertical = 6.dp),
                horizontalArrangement = Arrangement.spacedBy(4.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                items.forEachIndexed { index, item ->
                    val selected = index == selectedIndex
                    val activeBg by animateColorAsState(
                        targetValue = if (selected) palette.pillNavActiveBg else Color.Transparent,
                        animationSpec = tween(durationMillis = 180),
                        label = "navPillBg",
                    )
                    val contentTint by animateColorAsState(
                        targetValue = if (selected) palette.pillNavActiveText else palette.textSecondary,
                        animationSpec = tween(durationMillis = 180),
                        label = "navPillTint",
                    )

                    Column(
                        modifier = Modifier
                            .weight(1f)
                            .clip(RoundedCornerShape(24.dp))
                            .background(activeBg)
                            .clickable(role = Role.Tab) { onSelect(index) }
                            .padding(vertical = 7.dp, horizontal = 4.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.Center,
                    ) {
                        Box(contentAlignment = Alignment.TopEnd) {
                            Icon(
                                imageVector = item.icon,
                                contentDescription = item.label,
                                tint = contentTint,
                                modifier = Modifier.size(21.dp),
                            )
                            if (item.badgeDot) {
                                Box(
                                    modifier = Modifier
                                        .offset(x = 3.dp, y = (-2).dp)
                                        .size(7.dp)
                                        .clip(CircleShape)
                                        .background(palette.danger),
                                )
                            }
                        }
                        Spacer(Modifier.height(2.dp))
                        Text(
                            text = item.label,
                            color = contentTint,
                            fontSize = 11.sp,
                            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
            }
        }
    }
}
