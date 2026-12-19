package com.epidor.netagent

import com.google.gson.Gson
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import java.util.concurrent.TimeUnit

/**
 * Client HTTP vers le serveur Flask, avec authentification par clé API.
 *
 * Flux d'authentification (à faire une seule fois par tablette) :
 *   1. L'admin tape la "clé de provisioning" (secret partagé, connu du
 *      serveur) dans l'app au premier lancement.
 *   2. L'app appelle /register avec cette clé -> le serveur génère et
 *      retourne une clé API UNIQUE pour ce deviceId, stockée localement.
 *   3. Tous les appels suivants (/telemetry) envoient cette clé API dans
 *      l'en-tête "X-API-Key". Sans clé valide -> rejeté (401) par le serveur.
 *
 * serverBaseUrl attendu, ex: "http://192.168.1.50:5000" (SANS le /telemetry).
 */
class ApiClient(private val serverBaseUrl: String, private var apiKey: String? = null) {

    companion object {
        var lastError: String? = null
    }

    private val client = OkHttpClient.Builder()
        .connectTimeout(5, TimeUnit.SECONDS)
        .writeTimeout(5, TimeUnit.SECONDS)
        .readTimeout(5, TimeUnit.SECONDS)
        .build()

    private val gson = Gson()
    private val jsonMediaType = "application/json; charset=utf-8".toMediaType()

    fun setApiKey(key: String) {
        apiKey = key
    }

    /**
     * Enregistre ce device auprès du serveur avec la clé de provisioning.
     * Retourne la clé API générée par le serveur, ou null en cas d'échec
     * (mauvaise clé de provisioning, serveur injoignable, device déjà
     * enregistré avec une autre clé...).
     */
    fun register(provisioningKey: String, deviceId: String): String? {
        return try {
            val body = gson.toJson(mapOf("deviceId" to deviceId)).toRequestBody(jsonMediaType)
            val request = Request.Builder()
                .url("$serverBaseUrl/register")
                .addHeader("X-Provisioning-Key", provisioningKey)
                .post(body)
                .build()

            client.newCall(request).execute().use { response ->
                if (!response.isSuccessful) return null
                val responseBody = response.body?.string() ?: return null
                JSONObject(responseBody).optString("apiKey", null)
            }
        } catch (e: Exception) {
            lastError = "${e.javaClass.simpleName}: ${e.message}"
            android.util.Log.e("NetAgent_DEBUG", "Erreur register(): ${e.javaClass.simpleName} - ${e.message}", e)
            null
        }
    }
    /**
     * Envoie la télémétrie authentifiée. Retourne le corps de la réponse
     * (peut contenir un tableau "commands"), ou null en cas d'échec réseau
     * OU d'authentification refusée (401 -> clé API invalide/absente).
     */
    fun sendTelemetry(data: TelemetryData): String? {
        val key = apiKey ?: return null
        return try {
            val json = gson.toJson(data)
            val body = json.toRequestBody(jsonMediaType)
            val request = Request.Builder()
                .url("$serverBaseUrl/telemetry")
                .addHeader("X-API-Key", key)
                .post(body)
                .build()

            client.newCall(request).execute().use { response ->
                if (response.isSuccessful) response.body?.string() else null
            }
        } catch (e: Exception) {
            null
        }
    }
}
