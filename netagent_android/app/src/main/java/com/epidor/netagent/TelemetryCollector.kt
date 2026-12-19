package com.epidor.netagent

import android.app.KeyguardManager
import android.bluetooth.BluetoothAdapter
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.SharedPreferences
import android.location.LocationManager
import android.media.AudioManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.TrafficStats
import android.net.wifi.WifiManager
import android.os.BatteryManager
import android.os.Build
import android.os.Environment
import android.os.PowerManager
import android.os.StatFs
import android.provider.Settings
import java.io.File
import java.util.UUID

/**
 * Rassemble toutes les informations possibles sur la connexion et l'état
 * du device, sans nécessiter de root.
 */
object TelemetryCollector {

    private const val PREFS_NAME = "netagent_prefs"
    private const val KEY_DEVICE_ID = "device_id"

    fun getOrCreateDeviceId(context: Context): String {
        val prefs: SharedPreferences =
            context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        var id = prefs.getString(KEY_DEVICE_ID, null)
        if (id == null) {
            id = UUID.randomUUID().toString()
            prefs.edit().putString(KEY_DEVICE_ID, id).apply()
        }
        return id
    }

    fun collect(context: Context): TelemetryData {
        val connectivityManager =
            context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val wifiManager =
            context.applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager

        val networkType = getNetworkType(connectivityManager)

        var ssid: String? = null
        var bssid: String? = null
        var ipAddress: String? = null
        var linkSpeed: Int? = null
        var rssi: Int? = null
        var frequency: Int? = null
        var macAddress: String? = null

        try {
            val wifiInfo = wifiManager.connectionInfo
            if (wifiInfo != null && networkType == "WIFI") {
                // Le SSID/BSSID nécessitent ACCESS_FINE_LOCATION + localisation activée
                ssid = wifiInfo.ssid?.trim('"')
                bssid = wifiInfo.bssid
                ipAddress = intToIp(wifiInfo.ipAddress)
                linkSpeed = wifiInfo.linkSpeed
                rssi = wifiInfo.rssi
                frequency = wifiInfo.frequency
                macAddress = wifiInfo.macAddress // souvent "02:00:00:00:00:00" (randomisée)
            }
        } catch (e: SecurityException) {
            // Permission de localisation non accordée -> infos WiFi détaillées indisponibles
        }

        val gatewayIp = try {
            intToIp(wifiManager.dhcpInfo?.gateway ?: 0)
        } catch (e: Exception) { null }

        val dnsServers = mutableListOf<String>()
        try {
            val dhcp = wifiManager.dhcpInfo
            if (dhcp != null) {
                dnsServers.add(intToIp(dhcp.dns1))
                dnsServers.add(intToIp(dhcp.dns2))
            }
        } catch (e: Exception) { /* ignore */ }

        val batteryManager = context.getSystemService(Context.BATTERY_SERVICE) as BatteryManager
        val batteryLevel = batteryManager.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY)
        val isCharging = getRobustChargingState(context, batteryManager)

        // --- 3e vague : inventaire applicatif ---
        val apps = AppInventoryCollector.collect(context)

        // --- 3e vague : caméra (état continu via CameraStateMonitor, doit
        // avoir été démarré par NetworkMonitorService.onCreate) + NFC ---
        val cameraInUse = CameraStateMonitor.isCameraInUse()

        // --- 3e vague : SSID caché (indisponible avant Android 11 sans
        // ACCESS_FINE_LOCATION précis ; best-effort) ---
        val hiddenSsid = try {
            wifiManager.connectionInfo?.hiddenSSID
        } catch (e: Exception) { null }

        val sysInfo = SystemInfoCollector.collect(context, frequency, hiddenSsid)

        return TelemetryData(
            deviceId = getOrCreateDeviceId(context),
            deviceModel = Build.MODEL,
            manufacturer = Build.MANUFACTURER,
            androidVersion = Build.VERSION.RELEASE,
            networkType = networkType,
            ssid = ssid,
            bssid = bssid,
            ipAddress = ipAddress,
            linkSpeedMbps = linkSpeed,
            rssiDbm = rssi,
            frequencyMhz = frequency,
            gatewayIp = gatewayIp,
            dnsServers = dnsServers.filter { it != "0.0.0.0" },
            macAddress = macAddress,
            batteryLevel = batteryLevel,
            isCharging = isCharging,
            bytesReceived = TrafficStats.getTotalRxBytes(),
            bytesSent = TrafficStats.getTotalTxBytes(),
            isRooted = isDeviceRooted(),
            isDevModeEnabled = isDeveloperModeEnabled(context),
            isUsbDebuggingEnabled = isUsbDebuggingEnabled(context),
            isScreenLockEnabled = isScreenLockEnabled(context),
            isVpnActive = isVpnActive(connectivityManager),
            isBluetoothEnabled = isBluetoothEnabled(),
            isGpsEnabled = isGpsEnabled(context),
            isPowerSaveMode = isPowerSaveMode(context),
            isRingerSilent = isRingerSilent(context),
            isHotspotEnabled = isHotspotEnabled(wifiManager),
            isAirplaneModeEnabled = isAirplaneModeEnabled(context),
            isMobileDataEnabled = isMobileDataEnabled(connectivityManager),
            screenBrightnessPercent = getScreenBrightnessPercent(context),
            mediaVolumePercent = getMediaVolumePercent(context),
            isScreenOn = isScreenOn(context),
            freeStoragePercent = getFreeStoragePercent(),
            apps = apps,
            isCameraInUse = cameraInUse,
            isNfcEnabled = sysInfo.isNfcEnabled,
            apiLevel = sysInfo.apiLevel,
            securityPatch = sysInfo.securityPatch,
            buildNumber = sysInfo.buildNumber,
            uptimeMillis = sysInfo.uptimeMillis,
            isDeviceEncrypted = sysInfo.isDeviceEncrypted,
            wifiChannel = sysInfo.wifiChannel,
            isHiddenSsid = sysInfo.isHiddenSsid,
            chargerType = sysInfo.chargerType,
            totalRamMb = sysInfo.totalRamMb,
            availableRamMb = sysInfo.availableRamMb,
            isLowRamDevice = sysInfo.isLowRamDevice,
            totalStorageMb = sysInfo.totalStorageMb,
            usedStorageMb = sysInfo.usedStorageMb,
            simState = sysInfo.simState,
            carrierName = sysInfo.carrierName,
            mobileNetworkType = sysInfo.mobileNetworkType,
            isRoaming = sysInfo.isRoaming,
            hasAccelerometer = sysInfo.hasAccelerometer,
            hasGyroscope = sysInfo.hasGyroscope,
            hasProximitySensor = sysInfo.hasProximitySensor,
            hasLightSensor = sysInfo.hasLightSensor,
            timestamp = System.currentTimeMillis()
        )
    }

    /**
     * BatteryManager.isCharging() renvoie parfois "false" alors que le
     * téléphone est physiquement branché (statut NOT_CHARGING transitoire,
     * charge optimisée/planifiée par le fabricant, etc.). On croise donc
     * avec le broadcast sticky ACTION_BATTERY_CHANGED qui expose aussi
     * EXTRA_PLUGGED (branché secteur/USB/sans-fil), plus fiable.
     */
    private fun getRobustChargingState(context: Context, batteryManager: BatteryManager): Boolean {
        return try {
            val intentFilter = IntentFilter(Intent.ACTION_BATTERY_CHANGED)
            val batteryStatusIntent = context.registerReceiver(null, intentFilter)
            val status = batteryStatusIntent?.getIntExtra(BatteryManager.EXTRA_STATUS, -1) ?: -1
            val plugged = batteryStatusIntent?.getIntExtra(BatteryManager.EXTRA_PLUGGED, -1) ?: -1

            val statusSaysCharging = status == BatteryManager.BATTERY_STATUS_CHARGING ||
                    status == BatteryManager.BATTERY_STATUS_FULL
            val isPluggedIn = plugged == BatteryManager.BATTERY_PLUGGED_AC ||
                    plugged == BatteryManager.BATTERY_PLUGGED_USB ||
                    plugged == BatteryManager.BATTERY_PLUGGED_WIRELESS

            statusSaysCharging || isPluggedIn || batteryManager.isCharging
        } catch (e: Exception) {
            batteryManager.isCharging
        }
    }

    /**
     * Détection root basique (sans garantie à 100%, mais couvre les cas
     * les plus courants) : présence de binaires su connus + build tags de
     * test, sans nécessiter de permission particulière.
     */
    private fun isDeviceRooted(): Boolean {
        val suPaths = arrayOf(
            "/system/bin/su", "/system/xbin/su", "/sbin/su",
            "/system/su", "/su/bin/su", "/system/bin/failsafe/su",
            "/data/local/xbin/su", "/data/local/bin/su", "/data/local/su"
        )
        val suExists = suPaths.any { File(it).exists() }
        val testKeys = Build.TAGS?.contains("test-keys") == true
        return suExists || testKeys
    }

    private fun isDeveloperModeEnabled(context: Context): Boolean {
        return try {
            Settings.Global.getInt(
                context.contentResolver,
                Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0
            ) == 1
        } catch (e: Exception) {
            false
        }
    }

    private fun isUsbDebuggingEnabled(context: Context): Boolean {
        return try {
            Settings.Global.getInt(context.contentResolver, Settings.Global.ADB_ENABLED, 0) == 1
        } catch (e: Exception) {
            false
        }
    }

    /** true si un verrouillage d'écran (PIN/schéma/mot de passe/biométrie) est configuré. */
    private fun isScreenLockEnabled(context: Context): Boolean {
        return try {
            val keyguardManager =
                context.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
            keyguardManager.isDeviceSecure
        } catch (e: Exception) {
            false
        }
    }

    private fun isVpnActive(cm: ConnectivityManager): Boolean {
        return try {
            val network = cm.activeNetwork ?: return false
            val capabilities = cm.getNetworkCapabilities(network) ?: return false
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
        } catch (e: Exception) {
            false
        }
    }

    /** Nécessite BLUETOOTH_CONNECT (Android 12+), demandée au runtime. */
    private fun isBluetoothEnabled(): Boolean {
        return try {
            val adapter = BluetoothAdapter.getDefaultAdapter()
            adapter?.isEnabled == true
        } catch (e: Exception) {
            false
        }
    }

    /** Ne nécessite PAS de permission de localisation : juste l'état du provider. */
    private fun isGpsEnabled(context: Context): Boolean {
        return try {
            val locationManager =
                context.getSystemService(Context.LOCATION_SERVICE) as LocationManager
            locationManager.isProviderEnabled(LocationManager.GPS_PROVIDER)
        } catch (e: Exception) {
            false
        }
    }

    private fun isPowerSaveMode(context: Context): Boolean {
        return try {
            val powerManager = context.getSystemService(Context.POWER_SERVICE) as PowerManager
            powerManager.isPowerSaveMode
        } catch (e: Exception) {
            false
        }
    }

    private fun isRingerSilent(context: Context): Boolean {
        return try {
            val audioManager = context.getSystemService(Context.AUDIO_SERVICE) as AudioManager
            audioManager.ringerMode == AudioManager.RINGER_MODE_SILENT ||
                    audioManager.ringerMode == AudioManager.RINGER_MODE_VIBRATE
        } catch (e: Exception) {
            false
        }
    }

    /**
     * Détection du partage de connexion (hotspot) : AUCUNE API publique fiable
     * n'existe pour ça sur Android moderne (restriction volontaire de Google,
     * TetheringManager est réservé aux apps système). On tente une méthode
     * cachée par réflexion à titre "best effort" ; si elle échoue (bloquée
     * par le greylist Android), on retourne null explicitement plutôt que
     * de mentir avec une valeur par défaut.
     */
    private fun isHotspotEnabled(wifiManager: WifiManager): Boolean? {
        return try {
            val method = wifiManager.javaClass.getDeclaredMethod("isWifiApEnabled")
            method.isAccessible = true
            method.invoke(wifiManager) as? Boolean
        } catch (e: Exception) {
            null   // indétectable sur cette version d'Android — limitation documentée
        }
    }

    private fun isAirplaneModeEnabled(context: Context): Boolean {
        return try {
            Settings.Global.getInt(context.contentResolver, Settings.Global.AIRPLANE_MODE_ON, 0) == 1
        } catch (e: Exception) {
            false
        }
    }

    /**
     * Comme pour le hotspot, aucune API publique fiable ne donne l'état
     * "data mobile activée/désactivée" pour une app tierce sur Android
     * moderne. Tentative best-effort par réflexion ; null si indisponible.
     */
    private fun isMobileDataEnabled(cm: ConnectivityManager): Boolean? {
        return try {
            val method = cm.javaClass.getDeclaredMethod("getMobileDataEnabled")
            method.isAccessible = true
            method.invoke(cm) as? Boolean
        } catch (e: Exception) {
            null
        }
    }

    private fun getScreenBrightnessPercent(context: Context): Int {
        return try {
            val raw = Settings.System.getInt(context.contentResolver, Settings.System.SCREEN_BRIGHTNESS)
            ((raw / 255.0) * 100).toInt().coerceIn(0, 100)
        } catch (e: Exception) {
            -1   // indisponible
        }
    }

    private fun getMediaVolumePercent(context: Context): Int {
        return try {
            val audioManager = context.getSystemService(Context.AUDIO_SERVICE) as AudioManager
            val current = audioManager.getStreamVolume(AudioManager.STREAM_MUSIC)
            val max = audioManager.getStreamMaxVolume(AudioManager.STREAM_MUSIC)
            if (max > 0) ((current.toDouble() / max) * 100).toInt() else 0
        } catch (e: Exception) {
            -1
        }
    }

    private fun isScreenOn(context: Context): Boolean {
        return try {
            val powerManager = context.getSystemService(Context.POWER_SERVICE) as PowerManager
            powerManager.isInteractive
        } catch (e: Exception) {
            true
        }
    }

    private fun getFreeStoragePercent(): Int {
        return try {
            val stat = StatFs(Environment.getDataDirectory().path)
            val total = stat.blockCountLong * stat.blockSizeLong
            val free = stat.availableBlocksLong * stat.blockSizeLong
            if (total > 0) ((free.toDouble() / total) * 100).toInt() else -1
        } catch (e: Exception) {
            -1
        }
    }

    private fun getNetworkType(cm: ConnectivityManager): String {
        val network = cm.activeNetwork ?: return "NONE"
        val capabilities = cm.getNetworkCapabilities(network) ?: return "NONE"
        return when {
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "WIFI"
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "MOBILE"
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ETHERNET"
            else -> "AUTRE"
        }
    }

    private fun intToIp(ip: Int): String {
        return String.format(
            "%d.%d.%d.%d",
            ip and 0xff,
            ip shr 8 and 0xff,
            ip shr 16 and 0xff,
            ip shr 24 and 0xff
        )
    }
}
