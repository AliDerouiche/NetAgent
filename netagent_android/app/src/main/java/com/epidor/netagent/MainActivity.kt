package com.epidor.netagent

import android.Manifest
import android.content.Intent
import android.content.SharedPreferences
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.widget.Button
import android.widget.EditText
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import java.util.concurrent.Executors

class MainActivity : AppCompatActivity() {

    private lateinit var serverIpInput: EditText
    private lateinit var intervalInput: EditText
    private lateinit var provisioningKeyInput: EditText
    private lateinit var statusText: TextView
    private lateinit var prefs: SharedPreferences

    private val executor = Executors.newSingleThreadExecutor()
    private val mainHandler = Handler(Looper.getMainLooper())

    private val requiredPermissions = mutableListOf(
        Manifest.permission.ACCESS_FINE_LOCATION,
        Manifest.permission.ACCESS_WIFI_STATE,
        Manifest.permission.ACCESS_NETWORK_STATE,
        // Best-effort : SIM / opérateur / type de réseau mobile. La collecte
        // reste robuste (null) même si l'admin refuse cette permission.
        Manifest.permission.READ_PHONE_STATE
    ).apply {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            add(Manifest.permission.POST_NOTIFICATIONS)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            add(Manifest.permission.BLUETOOTH_CONNECT)
        }
    }.toTypedArray()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        prefs = getSharedPreferences("netagent_prefs", MODE_PRIVATE)

        serverIpInput = findViewById(R.id.serverIpInput)
        intervalInput = findViewById(R.id.intervalInput)
        provisioningKeyInput = findViewById(R.id.provisioningKeyInput)
        statusText = findViewById(R.id.statusText)

        serverIpInput.setText(prefs.getString("last_subnet_input", "192.168.1"))
        intervalInput.setText(prefs.getInt("last_interval", 20).toString())

        val hasApiKey = prefs.getString("api_key", null) != null
        if (hasApiKey) {
            provisioningKeyInput.hint = "Déjà enregistrée — clé API stockée"
            statusText.text = "Statut : tablette déjà enregistrée, prête à démarrer"
        }

        // Redémarrage silencieux (autostart constructeur, kill mémoire...) :
        // utilise UNIQUEMENT la dernière config persistée, jamais ce qui est
        // tapé à l'écran (qui peut être un champ vide/périmé à ce stade).
        // Le clic manuel sur "Démarrer", lui, fait l'inverse : voir startFlow().
        if (hasApiKey && hasAllPermissions()) {
            resumeSilently()
        }

        findViewById<Button>(R.id.startButton).setOnClickListener {
            if (hasAllPermissions()) {
                startFlow()
            } else {
                ActivityCompat.requestPermissions(this, requiredPermissions, 100)
            }
        }

        findViewById<Button>(R.id.stopButton).setOnClickListener {
            stopService(Intent(this, NetworkMonitorService::class.java))
            statusText.text = "Statut : arrêté"
        }
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == 100 && hasAllPermissions()) {
            startFlow()
        } else {
            statusText.text = "Statut : permissions manquantes (SSID/BSSID indisponibles)"
        }
    }

    private fun hasAllPermissions(): Boolean {
        return requiredPermissions.all {
            ContextCompat.checkSelfPermission(this, it) == PackageManager.PERMISSION_GRANTED
        }
    }

    /**
     * Reprise silencieuse (autostart, redémarrage après kill mémoire...) :
     * repart STRICTEMENT avec la dernière config qui a fonctionné, jamais
     * avec le contenu du champ IP à l'écran. C'est le pendant exact de
     * startFlow() pour le cas "personne n'est là pour cliquer".
     */
    private fun resumeSilently() {
        val apiKey = prefs.getString("api_key", null) ?: return
        val ip = prefs.getString("last_server_ip", null) ?: return
        val interval = prefs.getInt("last_interval", 20).toLong()
        startMonitoring(ip, interval, apiKey)
    }

    /**
     * Décide s'il faut d'abord enregistrer la tablette (1ère fois, besoin
     * de la clé de provisioning) ou si une clé API est déjà stockée
     * (lancements suivants -> on démarre directement le service).
     *
     * IMPORTANT : contrairement à resumeSilently(), cette fonction est
     * déclenchée par un clic humain sur "Démarrer" -> ce qui est tapé dans
     * le champ IP est TOUJOURS pris en compte et prioritaire, même si une
     * clé API existe déjà. C'est ce qui permet de changer de réseau (ex:
     * 192.168.1 -> 172.168.1) et de voir la nouvelle config utilisée dès
     * maintenant ET persistée pour les prochains autostart.
     *
     * Le champ IP accepte 2 formats :
     *  - IP complète "192.168.1.181" -> connexion directe à cette IP précise.
     *  - Préfixe seul "192.168.1" (2 points) -> scan automatique de .2 à
     *    .254 pour trouver le serveur, sans avoir besoin de connaître
     *    l'IP exacte du PC administrateur.
     */
    private fun startFlow() {
        val rawInput = serverIpInput.text.toString().trim()
        val interval = intervalInput.text.toString().toLongOrNull() ?: 20L
        prefs.edit()
            .putString("last_subnet_input", rawInput)
            .putInt("last_interval", interval.toInt())
            .apply()

        val deviceId = TelemetryCollector.getOrCreateDeviceId(applicationContext)
        val dotCount = rawInput.count { it == '.' }
        val existingApiKey = prefs.getString("api_key", null)

        if (existingApiKey != null) {
            // Déjà enregistrée. Ce que l'utilisateur vient de taper est
            // prioritaire sur l'ancienne config (permet de changer de
            // réseau). MAIS si c'est un préfixe identique à celui de l'IP
            // déjà connue et fonctionnelle, on réutilise cette IP direct
            // au lieu de rescanner 253 adresses à chaque Stop -> Démarrer :
            // plus rapide, et surtout plus fiable (un scan réseau n'est
            // jamais garanti à 100%, inutile de le refaire quand on sait
            // déjà où est le serveur).
            val cachedIp = prefs.getString("last_server_ip", null)
            val cachedPrefix = cachedIp?.substringBeforeLast(".")

            if (dotCount >= 3) {
                // IP complète explicite -> utilisation directe, écrase l'ancienne
                prefs.edit().putString("last_server_ip", rawInput).apply()
                statusText.text = "Statut : connexion à $rawInput ..."
                startMonitoring(rawInput, interval, existingApiKey)
            } else if (cachedIp != null && cachedPrefix == rawInput) {
                // Même préfixe que la dernière connexion réussie -> chemin rapide
                statusText.text = "Statut : reconnexion à $cachedIp ..."
                startMonitoring(cachedIp, interval, existingApiKey)
            } else {
                // Préfixe explicite différent (ou jamais connecté) -> on force
                // le scan sur CE préfixe précis
                statusText.text = "Statut : recherche du serveur sur $rawInput.2-254 ..."
                executor.submit {
                    val foundIp = ServerDiscovery.discover(applicationContext, existingApiKey, deviceId, rawInput)
                    mainHandler.post {
                        if (foundIp != null) {
                            prefs.edit().putString("last_server_ip", foundIp).apply()
                            statusText.text = "Statut : serveur trouvé sur $foundIp ✓"
                            startMonitoring(foundIp, interval, existingApiKey)
                        } else {
                            statusText.text = "Statut : aucun serveur trouvé sur $rawInput.2-254 " +
                                "(vérifie que le serveur tourne sur ce réseau)"
                        }
                    }
                }
            }
            return
        }

        val provisioningKey = provisioningKeyInput.text.toString().trim()
        if (provisioningKey.isEmpty()) {
            statusText.text = "Statut : entre la clé de provisioning (1ère connexion uniquement)"
            return
        }

        if (dotCount >= 3) {
            // IP complète tapée directement -> comportement historique
            registerDirect(rawInput, provisioningKey, deviceId, interval)
        } else {
            // Préfixe seul -> scan du sous-réseau pour trouver le serveur
            statusText.text = "Statut : recherche du serveur sur $rawInput.2-254 ..."
            executor.submit {
                val result = ServerDiscovery.discoverForRegistration(rawInput, provisioningKey, deviceId)
                mainHandler.post {
                    if (result != null) {
                        val (foundIp, apiKey) = result
                        prefs.edit()
                            .putString("api_key", apiKey)
                            .putString("last_server_ip", foundIp)
                            .apply()
                        statusText.text = "Statut : serveur trouvé sur $foundIp ✓"
                        startMonitoring(foundIp, interval, apiKey)
                    } else {
                        statusText.text = "Statut : aucun serveur NetAgent trouvé sur $rawInput.2-254 " +
                            "(vérifie la clé de provisioning et que le serveur tourne)"
                    }
                }
            }
        }
    }

    private fun registerDirect(ip: String, provisioningKey: String, deviceId: String, interval: Long) {
        statusText.text = "Statut : enregistrement en cours..."
        val serverBaseUrl = "http://$ip:5000"

        executor.submit {
            val apiClient = ApiClient(serverBaseUrl)
            val apiKey = apiClient.register(provisioningKey, deviceId)

            mainHandler.post {
                if (apiKey != null) {
                    prefs.edit()
                        .putString("api_key", apiKey)
                        .putString("last_server_ip", ip)
                        .apply()
                    statusText.text = "Statut : enregistrement réussi ✓"
                    startMonitoring(ip, interval, apiKey)
                } else {
                    statusText.text = "Statut : échec — ${ApiClient.lastError ?: "raison inconnue"}"
                }
            }
        }
    }

    private fun startMonitoring(ip: String, interval: Long, apiKey: String) {
        val serverBaseUrl = "http://$ip:5000"

        val intent = Intent(this, NetworkMonitorService::class.java).apply {
            putExtra(NetworkMonitorService.EXTRA_SERVER_BASE_URL, serverBaseUrl)
            putExtra(NetworkMonitorService.EXTRA_API_KEY, apiKey)
            putExtra(NetworkMonitorService.EXTRA_INTERVAL_SECONDS, interval)
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(intent)
        } else {
            startService(intent)
        }

        requestIgnoreBatteryOptimizations()

        statusText.text = "Statut : actif → $serverBaseUrl (toutes les ${interval}s)"
    }

    /**
     * Demande une seule fois l'exemption de la mise en veille agressive
     * (Doze/App Standby). Sans ça, Android peut retarder ou couper les
     * envois de télémétrie en arrière-plan sur certains OEM (Samsung,
     * Xiaomi...). L'utilisateur/admin doit accepter la boîte de dialogue
     * système qui s'affiche — ce n'est pas automatique et ne peut pas
     * l'être (protection anti-abus volontaire de Google).
     */
    private fun requestIgnoreBatteryOptimizations() {
        try {
            val pm = getSystemService(POWER_SERVICE) as android.os.PowerManager
            if (!pm.isIgnoringBatteryOptimizations(packageName)) {
                val intent = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply {
                    data = android.net.Uri.parse("package:$packageName")
                }
                startActivity(intent)
            }
        } catch (e: Exception) {
            // Certains OEM (MIUI, etc.) restreignent cet intent -> échec silencieux,
            // le service continue de fonctionner via START_STICKY malgré tout.
        }
    }
}
