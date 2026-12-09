package com.d3c0ix.guard.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable

private val D3DarkColorScheme = darkColorScheme(
    primary = D3Colors.AccentPrimary,
    onPrimary = D3Colors.Background,
    secondary = D3Colors.AccentSecondary,
    onSecondary = D3Colors.Background,
    background = D3Colors.Background,
    onBackground = D3Colors.TextPrimary,
    surface = D3Colors.SurfaceBase,
    onSurface = D3Colors.TextPrimary,
    surfaceVariant = D3Colors.SurfaceElevated,
    onSurfaceVariant = D3Colors.TextSecondary,
    outline = D3Colors.BorderSubtle,
    error = D3Colors.Critical,
    onError = D3Colors.TextPrimary,
)

@Composable
fun D3c0ixTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = D3DarkColorScheme,
        typography = D3Typography,
        shapes = D3Shapes,
        content = content,
    )
}

