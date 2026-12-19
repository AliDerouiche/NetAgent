package com.epidor.netagent

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Intent
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.provider.Settings
import androidx.core.app.NotificationCompat
import org.json.JSONArray
import java.util.concurrent.Executors
import kotlin.random.Random

class NetworkMonitorService : Service() {

    companion object {
        const val CHANNEL_ID = "netagent_channel"
        const val ADMIN_CHANNEL_ID = "netagent_admin_channel"
        const val NOTIFICATION_ID = 1
        const val EXTRA_SERVER_BASE_URL = "server_base_url"
        const val EXTRA_API_KEY = "api_key"
        const val EXTRA_INTERVAL_SECONDS = "interval_seconds"
        const val DEFAULT_INTERVAL_SECONDS = 20L
    }

    private val handler = Handler(Looper.getMainLooper())
    private val executor = Executors.newSingleThreadExecutor()
    private var apiClient: ApiClient? = null
    private var intervalSeconds = DEFAULT_INTERVAL_SECONDS
    private var currentDeviceId: String = ""
    private var currentApiKey: String? = null

    // --- Découverte réseau : ne scanner qu'après plusieurs échecs consécutifs,
    // jamais plus souvent qu'une fois par COOLDOWN, pour ne pas spammer le LAN. ---
    private var consecutiveFailures = 0
    private var lastDiscoveryAttemptMs = 0L
    private val FAILURES_BEFORE_DISCOVERY = 3
    private val DISCOVERY_COOLDOWN_MS = 60_000L

    private val collectAndSendRunnable = object : Runnable {
        override fun run() {
            executor.submit {
                val data = TelemetryCollector.collect(applicationContext)
                val responseBody = apiClient?.sendTelemetry(data)
                if (responseBody != null) {
                    consecutiveFailures = 0
                    updateSendStatus(success = true)
                    handleServerResponse(responseBody)
                } else {
                    consecutiveFailures++
                    updateSendStatus(success = false)
                    maybeTriggerDiscovery()
                }
            }
            handler.postDelayed(this, intervalSeconds * 1000)
        }
    }

    /**
     * Journal minimal de diagnostic (sans ADB) : la notification reflète
     * l'état RÉEL du dernier envoi, et MainActivity peut relire ces mêmes
     * infos depuis les prefs pour les afficher à la réouverture de l'app.
     */
    private fun updateSendStatus(success: Boolean) {
        val prefs = getSharedPreferences("netagent_prefs", MODE_PRIVATE)
        prefs.edit()
            .putBoolean("last_send_success", success)
            .putLong("last_send_time", System.currentTimeMillis())
            .putInt("consecutive_failures", consecutiveFailures)
            .apply()

        val manager = getSystemService(NotificationManager::class.java)
        manager.notify(NOTIFICATION_ID, buildNotification())
    }

    /**
     * Après FAILURES_BEFORE_DISCOVERY échecs d'affilée (~1 min à 20s
     * d'intervalle), on suppose que l'IP configurée n'est plus la bonne
     * (PC admin redémarré avec une nouvelle IP DHCP, ou serveur relancé
     * sur le PC d'un autre membre de l'équipe) et on scanne le sous-réseau.
     * Si une IP valide est trouvée, on bascule dessus et on la persiste.
     */
    private fun maybeTriggerDiscovery() {
        if (consecutiveFailures < FAILURES_BEFORE_DISCOVERY) return
        val now = System.currentTimeMillis()
        if (now - lastDiscoveryAttemptMs < DISCOVERY_COOLDOWN_MS) return
        lastDiscoveryAttemptMs = now

        val apiKey = currentApiKey ?: return
        val foundIp = ServerDiscovery.discover(applicationContext, apiKey, currentDeviceId)
        if (foundIp != null) {
            val newBaseUrl = "http://$foundIp:5000"
            apiClient = ApiClient(newBaseUrl, apiKey)
            consecutiveFailures = 0

            getSharedPreferences("netagent_prefs", MODE_PRIVATE).edit()
                .putString("last_server_ip", foundIp)
                .apply()
        }
    }

    override fun onCreate() {
        super.onCreate()
        createNotificationChannels()
        // Doit démarrer tôt : le callback caméra doit être enregistré AVANT
        // le premier cycle de collecte, sinon isCameraInUse() renverrait null.
        CameraStateMonitor.start(applicationContext)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val prefs = getSharedPreferences("netagent_prefs", MODE_PRIVATE)

        // Cas normal : MainActivity vient de démarrer le service avec une config fraîche.
        // Cas redémarrage auto (kill mémoire -> START_STICKY, ou boot -> BootReceiver) :
        // l'intent peut être null ou incomplet -> on retombe sur la dernière config connue,
        // sauvegardée à chaque démarrage réussi. C'est ce qui manquait avant : sans ce
        // fallback, un restart auto repartait avec une IP factice et une clé API null,
        // donc la notification s'affichait mais aucune télémétrie n'était réellement envoyée.
        val serverBaseUrl = intent?.getStringExtra(EXTRA_SERVER_BASE_URL)
            ?: prefs.getString("last_server_ip", null)?.let { "http://$it:5000" }

        val apiKey = intent?.getStringExtra(EXTRA_API_KEY)
            ?: prefs.getString("api_key", null)

        intervalSeconds = intent?.getLongExtra(EXTRA_INTERVAL_SECONDS, -1L)?.takeIf { it > 0 }
            ?: prefs.getInt("last_interval", DEFAULT_INTERVAL_SECONDS.toInt()).toLong()

        if (serverBaseUrl == null || apiKey == null) {
            // Jamais configurée / jamais enregistrée -> rien à surveiller, on s'arrête
            // proprement plutôt que de tourner dans le vide avec une notification mensongère.
            stopSelf()
            return START_NOT_STICKY
        }

        // On persiste systématiquement la config utilisée, qu'elle vienne de l'intent
        // ou des prefs -> garantit que le PROCHAIN restart auto aura toujours la bonne
        // config, même après plusieurs redémarrages en cascade.
        val ipOnly = serverBaseUrl.removePrefix("http://").substringBefore(":")
        prefs.edit()
            .putString("last_server_ip", ipOnly)
            .putString("api_key", apiKey)
            .putInt("last_interval", intervalSeconds.toInt())
            .apply()

        apiClient = ApiClient(serverBaseUrl, apiKey)
        currentApiKey = apiKey
        currentDeviceId = TelemetryCollector.getOrCreateDeviceId(applicationContext)

        startForeground(NOTIFICATION_ID, buildNotification())
        handler.removeCallbacks(collectAndSendRunnable)
        handler.post(collectAndSendRunnable)

        return START_STICKY
    }

    override fun onDestroy() {
        super.onDestroy()
        handler.removeCallbacks(collectAndSendRunnable)
        executor.shutdownNow()
        CameraStateMonitor.stop()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    /**
     * Traite les commandes envoyées par l'administrateur depuis le dashboard.
     * Format attendu : {"status":"ok","commands":[{"type":"notify","message":"..."}]}
     */
    private fun handleServerResponse(responseBody: String) {
        try {
            val json = org.json.JSONObject(responseBody)
            val commands: JSONArray = json.optJSONArray("commands") ?: return

            for (i in 0 until commands.length()) {
                val command = commands.getJSONObject(i)
                when (command.optString("type")) {
                    "notify" -> showAdminNotification(command.optString("message", ""))
                    "open_wifi_settings" -> {
                        showAdminNotification("⚠️ Alerte sécurité : veuillez vérifier/désactiver le WiFi")
                        openSettingsScreen(Settings.ACTION_WIFI_SETTINGS)
                    }
                    "open_bluetooth_settings" -> {
                        showAdminNotification("⚠️ Alerte sécurité : veuillez vérifier/désactiver le Bluetooth")
                        openSettingsScreen(Settings.ACTION_BLUETOOTH_SETTINGS)
                    }
                }
            }
        } catch (e: Exception) {
            // Réponse mal formée ou vide -> on ignore silencieusement
        }
    }

    private fun showAdminNotification(message: String) {
        if (message.isBlank()) return
        val notification = NotificationCompat.Builder(this, ADMIN_CHANNEL_ID)
            .setContentTitle("Administrateur")
            .setContentText(message)
            .setStyle(NotificationCompat.BigTextStyle().bigText(message))
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .build()

        val manager = getSystemService(NotificationManager::class.java)
        // ID aléatoire pour empiler plusieurs messages sans les écraser
        manager.notify(Random.nextInt(1000, 999999), notification)
    }

    /**
     * Ouvre l'écran de paramètres demandé. Ne peut PAS couper le WiFi/Bluetooth
     * silencieusement (restriction Android 10+) : ceci guide l'utilisateur vers
     * l'action, ça ne l'effectue pas à sa place.
     */
    private fun openSettingsScreen(action: String) {
        try {
            val intent = Intent(action).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            startActivity(intent)
        } catch (e: Exception) {
            // Certains OEM restreignent ces intents -> échec silencieux
        }
    }

    private fun buildNotification(): android.app.Notification {
        val prefs = getSharedPreferences("netagent_prefs", MODE_PRIVATE)
        val lastSuccess = prefs.getBoolean("last_send_success", true)
        val lastTime = prefs.getLong("last_send_time", 0L)
        val failures = prefs.getInt("consecutive_failures", 0)

        val text = when {
            lastTime == 0L -> "Surveillance réseau en cours"
            lastSuccess -> "✓ Dernier envoi OK (${timeAgo(lastTime)})"
            else -> "⚠ Échec d'envoi ($failures fois) — ${timeAgo(lastTime)}"
        }

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("NetAgent actif")
            .setContentText(text)
            .setSmallIcon(android.R.drawable.ic_menu_info_details)
            .setOngoing(true)
            .build()
    }

    private fun timeAgo(timestampMs: Long): String {
        val elapsedSec = (System.currentTimeMillis() - timestampMs) / 1000
        return when {
            elapsedSec < 60 -> "il y a ${elapsedSec}s"
            elapsedSec < 3600 -> "il y a ${elapsedSec / 60}min"
            else -> "il y a ${elapsedSec / 3600}h"
        }
    }

    private fun createNotificationChannels() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val manager = getSystemService(NotificationManager::class.java)

            manager.createNotificationChannel(
                NotificationChannel(
                    CHANNEL_ID, "NetAgent Monitoring", NotificationManager.IMPORTANCE_LOW
                )
            )
            manager.createNotificationChannel(
                NotificationChannel(
                    ADMIN_CHANNEL_ID, "Messages administrateur", NotificationManager.IMPORTANCE_HIGH
                )
            )
        }
    }
}
