package com.epidor.netagent

/**
 * Représente un instantané des informations réseau/device collectées
 * sur la tablette, envoyé au dashboard PC.
 */
data class TelemetryData(
    val deviceId: String,          // identifiant stable généré au 1er lancement
    val deviceModel: String,
    val manufacturer: String,
    val androidVersion: String,

    val networkType: String,       // WIFI / MOBILE / ETHERNET / NONE
    val ssid: String?,
    val bssid: String?,
    val ipAddress: String?,
    val linkSpeedMbps: Int?,
    val rssiDbm: Int?,             // force du signal WiFi
    val frequencyMhz: Int?,

    val gatewayIp: String?,
    val dnsServers: List<String>,
    val macAddress: String?,       // souvent randomisée depuis Android 6+ (limitation connue)

    val batteryLevel: Int,
    val isCharging: Boolean,

    val bytesReceived: Long,       // total depuis le dernier boot (TrafficStats)
    val bytesSent: Long,

    // --- Signaux de sécurité du device ---
    val isRooted: Boolean,
    val isDevModeEnabled: Boolean,
    val isUsbDebuggingEnabled: Boolean,
    val isScreenLockEnabled: Boolean,
    val isVpnActive: Boolean,

    // --- Statuts matériels supplémentaires ---
    val isBluetoothEnabled: Boolean,
    val isGpsEnabled: Boolean,
    val isPowerSaveMode: Boolean,
    val isRingerSilent: Boolean,
    val isHotspotEnabled: Boolean?,   // null = indétectable (limitation API Android, best-effort)

    // --- Statuts complémentaires (2e vague) ---
    val isAirplaneModeEnabled: Boolean,
    val isMobileDataEnabled: Boolean?,  // null = indétectable (limitation API Android, best-effort)
    val screenBrightnessPercent: Int,
    val mediaVolumePercent: Int,
    val isScreenOn: Boolean,
    val freeStoragePercent: Int,

    // --- Inventaire applicatif (3e vague) ---
    val apps: List<AppInfo>,

    // --- Capteurs de confidentialité (3e vague) ---
    val isCameraInUse: Boolean?,     // null = callback pas encore initialisé
    val isNfcEnabled: Boolean?,      // null = pas de puce NFC sur ce device

    // --- Infos système & réseau supplémentaires (3e vague, "faciles SDK") ---
    val apiLevel: Int,
    val securityPatch: String?,
    val buildNumber: String?,
    val uptimeMillis: Long,
    val isDeviceEncrypted: Boolean?,   // null = statut indéterminable sur ce device
    val wifiChannel: Int?,             // dérivé de frequencyMhz
    val isHiddenSsid: Boolean?,
    val chargerType: String?,          // AC / USB / WIRELESS / NONE
    val totalRamMb: Long,
    val availableRamMb: Long,
    val isLowRamDevice: Boolean,
    val totalStorageMb: Long,
    val usedStorageMb: Long,
    val simState: String?,             // ABSENT / READY / LOCKED / UNKNOWN...
    val carrierName: String?,
    val mobileNetworkType: String?,    // best-effort, nécessite READ_PHONE_STATE
    val isRoaming: Boolean?,
    val hasAccelerometer: Boolean,
    val hasGyroscope: Boolean,
    val hasProximitySensor: Boolean,
    val hasLightSensor: Boolean,

    val timestamp: Long             // epoch millis
)
