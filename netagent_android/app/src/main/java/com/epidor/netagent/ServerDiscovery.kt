package com.epidor.netagent

import android.content.Context
import android.net.wifi.WifiManager
import okhttp3.MediaType.Companion.toMediaTypeOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/**
 * Découverte automatique du serveur NetAgent sur le réseau local.
 *
 * Problème résolu : l'IP du PC administrateur (ou celle d'un autre membre
 * de l'équipe sécu qui reprend la surveillance sur SON PC) peut changer à
 * tout moment (DHCP). Plutôt que de reconfigurer chaque tablette à la main,
 * on scanne tout le sous-réseau /24 de la tablette (ex: 192.168.1.2 à
 * 192.168.1.254) et on interroge chaque IP en parallèle sur le endpoint
 * léger GET /discover, en envoyant la clé API déjà connue de la tablette.
 *
 * Sécurité : /discover ne répond "ok" QUE si la clé API fournie correspond
 * bien au deviceId côté serveur (voir apply_security_rules côté Flask) ->
 * un scan ne "trouve" jamais un serveur au hasard, seulement CELUI qui a
 * déjà enregistré cette tablette. Ça permet le partage légitime entre PCs
 * de l'équipe (même clé API, même deviceId) sans ouvrir la porte à
 * n'importe quel service tournant sur le port 5000 ailleurs sur le LAN.
 *
 * Coût : ~250 hôtes scannés en parallèle (pool de 40 threads), timeout
 * court (400ms) par hôte -> ~1 à 3s au total. Ne doit PAS être appelé à
 * chaque cycle de télémétrie (20s), seulement après plusieurs échecs
 * consécutifs, avec un cooldown (voir NetworkMonitorService).
 */
object ServerDiscovery {

    private const val PORT = 5000
    private const val CONNECT_TIMEOUT_MS = 400L
    private const val THREAD_POOL_SIZE = 40

    private val discoveryClient = OkHttpClient.Builder()
        .connectTimeout(CONNECT_TIMEOUT_MS, TimeUnit.MILLISECONDS)
        .readTimeout(CONNECT_TIMEOUT_MS, TimeUnit.MILLISECONDS)
        .build()

    /**
     * Calcule le préfixe /24 de la tablette (ex: "192.168.1") à partir de
     * son IP WiFi actuelle. Retourne null si non connectée en WiFi.
     * Hypothèse : réseau /24 classique (masque 255.255.255.0), le cas de
     * loin le plus courant en entreprise/PME. Un masque différent (VLAN
     * /23, /22...) ne serait pas couvert par ce scan.
     */
    private fun getLocalSubnetPrefix(context: Context): String? {
        return try {
            val wifiManager = context.applicationContext
                .getSystemService(Context.WIFI_SERVICE) as WifiManager
            val ip = wifiManager.connectionInfo?.ipAddress ?: return null
            if (ip == 0) return null
            String.format(
                "%d.%d.%d",
                ip and 0xff, (ip shr 8) and 0xff, (ip shr 16) and 0xff
            )
        } catch (e: Exception) {
            null
        }
    }

    /**
     * Lance le scan et retourne l'IP (sans schéma ni port) du serveur trouvé,
     * ou null si rien n'a répondu correctement dans le sous-réseau.
     * Bloquant -> à appeler depuis un thread d'arrière-plan uniquement.
     */
    /**
     * @param explicitSubnetPrefix Si fourni (ex: "172.168.1"), scanne CE
     *   préfixe précis — utilisé quand l'utilisateur vient de le taper
     *   explicitement dans l'app. Si null, déduit le préfixe automatiquement
     *   de l'IP WiFi actuelle de la tablette — utilisé pour le rattrapage
     *   automatique en arrière-plan après plusieurs échecs d'envoi.
     */
    fun discover(
        context: Context,
        apiKey: String,
        deviceId: String,
        explicitSubnetPrefix: String? = null
    ): String? {
        val prefix = explicitSubnetPrefix ?: getLocalSubnetPrefix(context) ?: return null
        val executor = Executors.newFixedThreadPool(THREAD_POOL_SIZE)
        val found = AtomicReference<String>(null)
        val latch = CountDownLatch(253)   // hôtes .2 à .254

        for (host in 2..254) {
            executor.submit {
                try {
                    if (found.get() == null) {
                        val candidateIp = "$prefix.$host"
                        if (probe(candidateIp, apiKey, deviceId)) {
                            found.compareAndSet(null, candidateIp)
                        }
                    }
                } finally {
                    latch.countDown()
                }
            }
        }

        // Timeout global de sécurité (au cas où le pool traîne) : 8s max.
        latch.await(8, TimeUnit.SECONDS)
        executor.shutdownNow()
        return found.get()
    }

    /**
     * Variante utilisée au tout premier enregistrement (aucune clé API
     * connue pour l'instant) : scanne le préfixe /24 FOURNI PAR L'UTILISATEUR
     * (ex: "192.168.1") en tentant /register avec la clé de provisioning sur
     * chaque hôte .2 à .254. Le premier qui accepte la clé de provisioning
     * gagne -> on récupère directement (ip, apiKey) sans jamais avoir eu
     * besoin de connaître l'IP exacte du PC administrateur.
     *
     * Suppose que .1 est la passerelle (convention quasi universelle) donc
     * jamais scanné.
     */
    fun discoverForRegistration(
        subnetPrefix: String,
        provisioningKey: String,
        deviceId: String
    ): Pair<String, String>? {
        val executor = Executors.newFixedThreadPool(THREAD_POOL_SIZE)
        val found = AtomicReference<Pair<String, String>?>(null)
        val latch = CountDownLatch(253)

        for (host in 2..254) {
            executor.submit {
                try {
                    if (found.get() == null) {
                        val candidateIp = "$subnetPrefix.$host"
                        val apiKey = probeRegister(candidateIp, provisioningKey, deviceId)
                        if (apiKey != null) {
                            found.compareAndSet(null, Pair(candidateIp, apiKey))
                        }
                    }
                } finally {
                    latch.countDown()
                }
            }
        }

        latch.await(8, TimeUnit.SECONDS)
        executor.shutdownNow()
        return found.get()
    }

    private fun probeRegister(ip: String, provisioningKey: String, deviceId: String): String? {
        return try {
            val json = "{\"deviceId\":\"$deviceId\"}"
            val body = okhttp3.RequestBody.create(
                "application/json; charset=utf-8".toMediaTypeOrNull(), json
            )
            val request = Request.Builder()
                .url("http://$ip:$PORT/register")
                .addHeader("X-Provisioning-Key", provisioningKey)
                .post(body)
                .build()
            discoveryClient.newCall(request).execute().use { response ->
                if (!response.isSuccessful) return null
                val responseBody = response.body?.string() ?: return null
                org.json.JSONObject(responseBody).optString("apiKey", null)
            }
        } catch (e: Exception) {
            null
        }
    }

    private fun probe(ip: String, apiKey: String, deviceId: String): Boolean {
        return try {
            val request = Request.Builder()
                .url("http://$ip:$PORT/discover")
                .addHeader("X-API-Key", apiKey)
                .addHeader("X-Device-Id", deviceId)
                .get()
                .build()
            discoveryClient.newCall(request).execute().use { response ->
                response.isSuccessful
            }
        } catch (e: Exception) {
            false
        }
    }
}
