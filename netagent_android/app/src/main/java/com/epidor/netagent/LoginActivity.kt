package com.epidor.netagent

import android.content.Intent
import android.os.Bundle
import android.widget.Button
import android.widget.EditText
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import java.security.MessageDigest

/**
 * Écran d'accès administrateur affiché à l'ouverture de l'app.
 *
 * ⚠️ LIMITATION CONNUE (à documenter dans le rapport) : ces identifiants
 * sont vérifiés côté client, dans l'APK. Une personne qui décompile
 * l'application (outil gratuit, ~5 min) peut retrouver la logique de
 * vérification. Ce n'est PAS une protection contre un attaquant motivé,
 * mais un filtre raisonnable contre un usage accidentel/non autorisé de
 * l'app par quelqu'un qui prend la tablette en main. Le mot de passe est
 * comparé sous forme de hash SHA-256 plutôt qu'en clair, par bonne pratique,
 * mais un hash d'une valeur fixe connue reste retrouvable par un attaquant
 * qui a accès au code (attaque par dictionnaire triviale sur une valeur
 * codée en dur). Une vraie protection nécessiterait une authentification
 * côté serveur (ex: le compte administrateur vit sur le dashboard, pas
 * dans l'app), hors du périmètre d'un agent de télémétrie autonome.
 */
class LoginActivity : AppCompatActivity() {

    companion object {
        private const val VALID_USERNAME = "adminepidor"
        // SHA-256 de "epidorcyber2026" — évite de stocker le mot de passe en clair
        private const val VALID_PASSWORD_HASH =
            "8e72c211a46353618c39d2c14a742e0843f05538fca804c3543ce2f6d52deb08"
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // Login TOUJOURS requis à l'ouverture manuelle de l'app, même si la
        // tablette est déjà enregistrée. Le redémarrage automatique de la
        // surveillance (reboot -> BootReceiver, ou kill mémoire -> restart
        // du service) NE PASSE JAMAIS par cet écran : il démarre le service
        // directement, en arrière-plan, sans jamais afficher d'UI. Un
        // contournement du login ici exposerait la config (IP serveur,
        // intervalle) à quiconque a physiquement la tablette en main.
        setContentView(R.layout.activity_login)

        val usernameInput = findViewById<EditText>(R.id.usernameInput)
        val passwordInput = findViewById<EditText>(R.id.passwordInput)
        val errorText = findViewById<TextView>(R.id.errorText)
        val loginButton = findViewById<Button>(R.id.loginButton)

        loginButton.setOnClickListener {
            val username = usernameInput.text.toString().trim()
            val password = passwordInput.text.toString()

            if (username == VALID_USERNAME && sha256(password) == VALID_PASSWORD_HASH) {
                startActivity(Intent(this, MainActivity::class.java))
                finish()
            } else {
                errorText.text = "Identifiants incorrects"
                errorText.visibility = TextView.VISIBLE
            }
        }
    }

    private fun sha256(input: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(input.toByteArray())
        return digest.joinToString("") { "%02x".format(it) }
    }
}
