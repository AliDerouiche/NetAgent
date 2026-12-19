package com.epidor.netagent

/**
 * Représente une application installée sur la tablette, envoyée dans
 * l'inventaire applicatif à chaque cycle de télémétrie.
 */
data class AppInfo(
    val packageName: String,
    val appName: String,
    val versionName: String?,
    val firstInstallTime: Long,      // epoch millis
    val isSystemApp: Boolean,
    val installerPackageName: String?  // ex: "com.android.vending" (Play Store), null = sideloadée / inconnue
)
