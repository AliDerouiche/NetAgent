package com.epidor.netagent

import android.content.Context
import android.hardware.camera2.CameraManager
import android.os.Handler
import android.os.Looper
import java.util.concurrent.ConcurrentHashMap

/**
 * Surveille en continu si UNE caméra du device (avant ou arrière) est en
 * cours d'utilisation par n'importe quelle app (y compris système).
 *
 * Fonctionne via CameraManager.AvailabilityCallback : une caméra devient
 * "indisponible" dès qu'une app l'a ouverte, "disponible" quand elle la
 * relâche. C'est une API PUBLIQUE, volontairement accessible SANS la
 * permission android.permission.CAMERA (elle est prévue pour des cas comme
 * les widgets flash/torche qui doivent savoir si la caméra est libre).
 *
 * Limitation honnête : on sait QU'une caméra est utilisée, pas PAR QUI
 * (aucune API publique Android n'expose le package appelant, pour des
 * raisons de confidentialité — seul un profil Device Owner/MDM géré peut
 * aller plus loin).
 *
 * Doit être initialisé une seule fois (ex: NetworkMonitorService.onCreate)
 * et désenregistré à l'arrêt du service pour éviter une fuite de callback.
 */
object CameraStateMonitor {

    private var manager: CameraManager? = null
    private var callback: CameraManager.AvailabilityCallback? = null
    // cameraId -> occupée (true) / libre (false)
    private val busyState = ConcurrentHashMap<String, Boolean>()
    private var initialized = false

    fun start(context: Context) {
        if (initialized) return
        try {
            manager = context.applicationContext
                .getSystemService(Context.CAMERA_SERVICE) as CameraManager

            // Pré-remplissage : on considère chaque caméra détectée comme libre
            // jusqu'à preuve du contraire.
            try {
                manager?.cameraIdList?.forEach { id -> busyState[id] = false }
            } catch (e: Exception) { /* liste caméras indisponible sur cet OEM */ }

            callback = object : CameraManager.AvailabilityCallback() {
                override fun onCameraAvailable(cameraId: String) {
                    busyState[cameraId] = false
                }
                override fun onCameraUnavailable(cameraId: String) {
                    busyState[cameraId] = true
                }
            }
            manager?.registerAvailabilityCallback(callback!!, Handler(Looper.getMainLooper()))
            initialized = true
        } catch (e: Exception) {
            // Pas de CameraManager sur ce device, ou API refusée -> restera "null" côté collecte
            initialized = false
        }
    }

    fun stop() {
        try {
            callback?.let { manager?.unregisterAvailabilityCallback(it) }
        } catch (e: Exception) { /* ignore */ }
        initialized = false
        busyState.clear()
    }

    /** true = au moins une caméra active, false = toutes libres, null = état inconnu (jamais initialisé). */
    fun isCameraInUse(): Boolean? {
        if (!initialized) return null
        return busyState.values.any { it }
    }
}
