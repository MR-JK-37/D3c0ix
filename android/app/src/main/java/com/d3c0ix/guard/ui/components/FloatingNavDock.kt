package com.d3c0ix.guard.ui.components

import androidx.compose.animation.animateColorAsState
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.BugReport
import androidx.compose.material.icons.rounded.Home
import androidx.compose.material.icons.rounded.MonitorHeart
import androidx.compose.material.icons.rounded.MoreHoriz
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.d3c0ix.guard.ui.theme.D3Colors

enum class PrimaryNavDestination(
    val label: String,
    val icon: ImageVector,
) {
    HOME("Home", Icons.Rounded.Home),
    MONITOR("Monitor", Icons.Rounded.MonitorHeart),
    DECOY_TWIN("Decoy", Icons.Rounded.BugReport),
    INCIDENTS("Incidents", Icons.Rounded.Shield),
    MORE("More", Icons.Rounded.MoreHoriz),
}

@Composable
fun FloatingNavDock(
    selected: PrimaryNavDestination,
    onSelect: (PrimaryNavDestination) -> Unit,
    modifier: Modifier = Modifier,
) {
    Box(
        modifier = modifier
            .fillMaxWidth()
            .navigationBarsPadding()
            .padding(horizontal = 16.dp, vertical = 12.dp),
        contentAlignment = Alignment.Center,
    ) {
        val dockShape = RoundedCornerShape(999.dp)
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .shadow(16.dp, dockShape, ambientColor = Color.Black, spotColor = Color.Black)
                .clip(dockShape)
                .background(
                    Brush.horizontalGradient(
                        listOf(Color(0xEB1D110C), Color(0xEB27160F), Color(0xEB1D110C))
                    )
                )
                .border(1.dp, D3Colors.BorderSubtle, dockShape)
                .padding(horizontal = 8.dp, vertical = 6.dp),
            horizontalArrangement = Arrangement.SpaceEvenly,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            PrimaryNavDestination.entries.forEach { dest ->
                val isSelected = dest == selected
                val pillBg by animateColorAsState(
                    targetValue = if (isSelected) D3Colors.AccentPrimary else Color.Transparent,
                    label = "navPillBg",
                )
                val iconTint by animateColorAsState(
                    targetValue = if (isSelected) D3Colors.Background else D3Colors.TextMuted,
                    label = "navIconTint",
                )

                Column(
                    modifier = Modifier
                        .clip(RoundedCornerShape(999.dp))
                        .clickable(role = Role.Tab) { onSelect(dest) }
                        .semantics { contentDescription = dest.label }
                        .padding(horizontal = 10.dp, vertical = 4.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Box(
                        modifier = Modifier
                            .size(width = 44.dp, height = 32.dp)
                            .clip(CircleShape)
                            .background(pillBg),
                        contentAlignment = Alignment.Center,
                    ) {
                        Icon(
                            imageVector = dest.icon,
                            contentDescription = null,
                            tint = iconTint,
                            modifier = Modifier.size(20.dp),
                        )
                    }
                    Text(
                        text = dest.label,
                        style = MaterialTheme.typography.labelMedium,
                        color = if (isSelected) D3Colors.AccentSecondary else D3Colors.TextMuted,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
        }
    }
}

