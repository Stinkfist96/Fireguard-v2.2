package com.fireguard.android.core.model

import android.graphics.drawable.Drawable

/**
 * Representation of an installed Android application for Per-App Split Tunneling.
 */
data class AppInfo(
    val packageName: String,
    val appName: String,
    val isBypassed: Boolean = false,
    val isSystemApp: Boolean = false,
    val icon: Drawable? = null
)
