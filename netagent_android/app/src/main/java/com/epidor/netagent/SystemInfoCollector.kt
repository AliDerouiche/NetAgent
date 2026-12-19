package com.epidor.netagent

import android.app.ActivityManager
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.hardware.Sensor
import android.hardware.SensorManager
import android.nfc.NfcAdapter
import android.os.BatteryManager
import android.os.Build
import android.os.Environment
import android.os.StatFs
import android.os.SystemClock
import android.telephony.TelephonyManager

/**
 * Regroupe les métriques "faciles" demandées par l'équipe (2e liste) :
 * infos build/OS, RAM, stockage, SIM/opérateur, capteurs, chiffrement,
 * canal WiFi, type de chargeur, SSID caché.
 *
 * Tout ici est du SDK public sans permission dangereuse, SAUF le type de
 * réseau mobile / itinérance qui nécessite READ_PHONE_STATE côté manifeste
 * (déclarée) — protégé par try/catch au cas où l'utilisateur refuse le
 * runtime permission, pour ne jamais faire planter la collecte.
 */
object SystemInfoCollector {

    data class SystemInfo(
        val apiLevel: Int,
        val securityPatch: String?,
        val buildNumber: String?,
        val uptimeMillis: Long,
        val isDeviceEncrypted: Boolean?,
        val wifiChannel: Int?,
        val isHiddenSsid: Boolean?,
        val chargerType: String?,
        val totalRamMb: Long,
        val availableRamMb: Long,
        val isLowRamDevice: Boolean,
        val totalStorageMb: Long,
        val usedStorageMb: Long,
        val simState: String?,
        val carrierName: String?,
        val mobileNetworkType: String?,
        val isRoaming: Boolean?,
        val hasAccelerometer: Boolean,
        val hasGyroscope: Boolean,
        val hasProximitySensor: Boolean,
        val hasLightSensor: Boolean,
        val isNfcEnabled: Boolean?
    )

    fun collect(context: Context, wifiFrequencyMhz: Int?, isHiddenSsidRaw: Boolean?): SystemInfo {
        return SystemInfo(
            apiLevel = Build.VERSION.SDK_INT,
            securityPatch = safeGet { Build.VERSION.SECURITY_PATCH },
            buildNumber = safeGet { Build.DISPLAY },
            uptimeMillis = SystemClock.elapsedRealtime(),
            isDeviceEncrypted = getEncryptionStatus(context),
            wifiChannel = frequencyToChannel(wifiFrequencyMhz),
            isHiddenSsid = isHiddenSsidRaw,
            chargerType = getChargerType(context),
            totalRamMb = getRamInfo(context).first,
            availableRamMb = getRamInfo(context).second,
            isLowRamDevice = isLowRamDevice(context),
            totalStorageMb = getStorageInfo().first,
            usedStorageMb = getStorageInfo().second,
            simState = getSimState(context),
            carrierName = getCarrierName(context),
            mobileNetworkType = getMobileNetworkType(context),
            isRoaming = isRoaming(context),
            hasAccelerometer = hasSensor(context, Sensor.TYPE_ACCELEROMETER),
            hasGyroscope = hasSensor(context, Sensor.TYPE_GYROSCOPE),
            hasProximitySensor = hasSensor(context, Sensor.TYPE_PROXIMITY),
            hasLightSensor = hasSensor(context, Sensor.TYPE_LIGHT),
            isNfcEnabled = getNfcEnabled(context)
        )
    }

    private fun <T> safeGet(block: () -> T): T? = try { block() } catch (e: Exception) { null }

    /** Canal WiFi 2.4/5/6 GHz dérivé de la fréquence — formule standard IEEE 802.11. */
    private fun frequencyToChannel(freqMhz: Int?): Int? {
        if (freqMhz == null || freqMhz <= 0) return null
        return when {
            freqMhz == 2484 -> 14
            freqMhz in 2412..2472 -> (freqMhz - 2412) / 5 + 1
            freqMhz in 5170..5825 -> (freqMhz - 5000) / 5
            freqMhz in 5925..7125 -> (freqMhz - 5950) / 5 + 1   // WiFi 6E
            else -> null
        }
    }

    /**
     * Statut de chiffrement du stockage. API historique dépréciée côté
     * Google (pensée pour du chiffrement device-wide, remplacé par le
     * chiffrement par fichier depuis Android 10+, activé par défaut et
     * non désactivable) -> sur la plupart des devices récents, renverra
     * "chiffré" de façon fiable ; sur les plus anciens, peut renvoyer null.
     */
    @Suppress("DEPRECATION")
    private fun getEncryptionStatus(context: Context): Boolean? {
        return try {
            val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as? DevicePolicyManager
            when (dpm?.storageEncryptionStatus) {
                DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE,
                DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE_PER_USER -> true
                DevicePolicyManager.ENCRYPTION_STATUS_INACTIVE -> false
                else -> null
            }
        } catch (e: Exception) {
            null
        }
    }

    private fun getChargerType(context: Context): String? {
        return try {
            val bm = context.getSystemService(Context.BATTERY_SERVICE) as BatteryManager
            when {
                bm.isCharging.not() -> "NONE"
                else -> {
                    val intent = context.registerReceiver(
                        null, android.content.IntentFilter(android.content.Intent.ACTION_BATTERY_CHANGED)
                    )
                    when (intent?.getIntExtra(BatteryManager.EXTRA_PLUGGED, -1)) {
                        BatteryManager.BATTERY_PLUGGED_AC -> "AC"
                        BatteryManager.BATTERY_PLUGGED_USB -> "USB"
                        BatteryManager.BATTERY_PLUGGED_WIRELESS -> "WIRELESS"
                        else -> "UNKNOWN"
                    }
                }
            }
        } catch (e: Exception) {
            null
        }
    }

    /** Pair(totalMb, availableMb) */
    private fun getRamInfo(context: Context): Pair<Long, Long> {
        return try {
            val am = context.getSystemService(Context.ACTIVITY_SERVICE) as ActivityManager
            val info = ActivityManager.MemoryInfo()
            am.getMemoryInfo(info)
            Pair(info.totalMem / (1024 * 1024), info.availMem / (1024 * 1024))
        } catch (e: Exception) {
            Pair(-1L, -1L)
        }
    }

    private fun isLowRamDevice(context: Context): Boolean {
        return try {
            val am = context.getSystemService(Context.ACTIVITY_SERVICE) as ActivityManager
            am.isLowRamDevice
        } catch (e: Exception) {
            false
        }
    }

    /** Pair(totalMb, usedMb) — stockage interne (partition /data). */
    private fun getStorageInfo(): Pair<Long, Long> {
        return try {
            val stat = StatFs(Environment.getDataDirectory().path)
            val totalMb = (stat.blockCountLong * stat.blockSizeLong) / (1024 * 1024)
            val freeMb = (stat.availableBlocksLong * stat.blockSizeLong) / (1024 * 1024)
            Pair(totalMb, totalMb - freeMb)
        } catch (e: Exception) {
            Pair(-1L, -1L)
        }
    }

    private fun getSimState(context: Context): String? {
        return try {
            val tm = context.getSystemService(Context.TELEPHONY_SERVICE) as TelephonyManager
            when (tm.simState) {
                TelephonyManager.SIM_STATE_ABSENT -> "ABSENT"
                TelephonyManager.SIM_STATE_READY -> "READY"
                TelephonyManager.SIM_STATE_PIN_REQUIRED -> "PIN_REQUIRED"
                TelephonyManager.SIM_STATE_PUK_REQUIRED -> "PUK_REQUIRED"
                TelephonyManager.SIM_STATE_NETWORK_LOCKED -> "NETWORK_LOCKED"
                TelephonyManager.SIM_STATE_NOT_READY -> "NOT_READY"
                TelephonyManager.SIM_STATE_UNKNOWN -> "UNKNOWN"
                else -> "UNKNOWN"
            }
        } catch (e: Exception) {
            null
        }
    }

    private fun getCarrierName(context: Context): String? {
        return try {
            val tm = context.getSystemService(Context.TELEPHONY_SERVICE) as TelephonyManager
            tm.networkOperatorName?.takeIf { it.isNotBlank() }
        } catch (e: Exception) {
            null
        }
    }

    /** Nécessite READ_PHONE_STATE depuis Android 10 (API 29) -> renvoie null si refusée. */
    @Suppress("DEPRECATION")
    private fun getMobileNetworkType(context: Context): String? {
        return try {
            val tm = context.getSystemService(Context.TELEPHONY_SERVICE) as TelephonyManager
            when (tm.networkType) {
                TelephonyManager.NETWORK_TYPE_LTE -> "4G_LTE"
                TelephonyManager.NETWORK_TYPE_NR -> "5G_NR"
                TelephonyManager.NETWORK_TYPE_HSPA, TelephonyManager.NETWORK_TYPE_HSPAP -> "3G_HSPA"
                TelephonyManager.NETWORK_TYPE_UMTS -> "3G_UMTS"
                TelephonyManager.NETWORK_TYPE_EDGE -> "2G_EDGE"
                TelephonyManager.NETWORK_TYPE_GPRS -> "2G_GPRS"
                TelephonyManager.NETWORK_TYPE_UNKNOWN -> "UNKNOWN"
                else -> "OTHER"
            }
        } catch (e: SecurityException) {
            null   // permission READ_PHONE_STATE refusée
        } catch (e: Exception) {
            null
        }
    }

    private fun isRoaming(context: Context): Boolean? {
        return try {
            val tm = context.getSystemService(Context.TELEPHONY_SERVICE) as TelephonyManager
            tm.isNetworkRoaming
        } catch (e: Exception) {
            null
        }
    }

    private fun hasSensor(context: Context, type: Int): Boolean {
        return try {
            val sm = context.getSystemService(Context.SENSOR_SERVICE) as SensorManager
            sm.getDefaultSensor(type) != null
        } catch (e: Exception) {
            false
        }
    }

    private fun getNfcEnabled(context: Context): Boolean? {
        return try {
            val adapter = NfcAdapter.getDefaultAdapter(context) ?: return null  // pas de puce NFC
            adapter.isEnabled
        } catch (e: Exception) {
            null
        }
    }
}
