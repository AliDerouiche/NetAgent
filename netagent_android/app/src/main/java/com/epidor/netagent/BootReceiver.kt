package com.epidor.netagent

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.Build

/**
 * Redémarre automatiquement le service de surveillance après un reboot de
 * la tablette, sans que l'utilisateur ait besoin de réouvrir l'app.
 *
 * Ne fait rien si la tablette n'a jamais été enregistrée (pas de clé API
 * stockée) — évite de démarrer un service qui échouerait immédiatement.
 *
 * ⚠️ Ceci ne rend PAS l'app impossible à arrêter : un Force Arrêt manuel
 * depuis Paramètres > Applications reste et doit rester possible — c'est
 * volontairement le seul moyen d'arrêt prévu.
 */
class BootReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return

        val prefs = context.getSharedPreferences("netagent_prefs", Context.MODE_PRIVATE)
        val apiKey = prefs.getString("api_key", null) ?: return   // jamais enregistrée -> rien à faire
        val ip = prefs.getString("last_server_ip", null) ?: return
        val interval = prefs.getInt("last_interval", 20).toLong()

        val serviceIntent = Intent(context, NetworkMonitorService::class.java).apply {
            putExtra(NetworkMonitorService.EXTRA_SERVER_BASE_URL, "http://$ip:5000")
            putExtra(NetworkMonitorService.EXTRA_API_KEY, apiKey)
            putExtra(NetworkMonitorService.EXTRA_INTERVAL_SECONDS, interval)
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            context.startForegroundService(serviceIntent)
        } else {
            context.startService(serviceIntent)
        }
    }
}
