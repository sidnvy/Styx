package com.styx.host.vdisplay.selfheal

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import android.util.Base64
import org.json.JSONObject
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Encrypted storage (AndroidKeyStore AES-256-GCM) for the loopback ADB-over-TLS RSA-2048 identity. */
class AdbSelfHealStore(context: Context) {
    private val appContext = context.applicationContext
    private val file = AtomicFile(File(appContext.noBackupFilesDir, "styx-adb-selfheal.json"))
    private val alias = "styx-adb-selfheal-key"

    @Synchronized
    fun isPaired(): Boolean = loadState()?.paired == true

    @Synchronized
    fun loadState(): State? {
        if (!file.baseFile.exists()) return null
        return runCatching {
            val envelope = JSONObject(file.openRead().bufferedReader().use { it.readText() })
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(
                Cipher.DECRYPT_MODE,
                secretKey(),
                GCMParameterSpec(128, Base64.decode(envelope.getString("iv"), Base64.NO_WRAP)),
            )
            val plain = cipher.doFinal(Base64.decode(envelope.getString("data"), Base64.NO_WRAP))
                .toString(Charsets.UTF_8)
            val json = JSONObject(plain)
            State(
                pkcs8Pem = json.getString("pkcs8_pem"),
                androidPublicKey = json.getString("android_public_key"),
                paired = json.optBoolean("paired", false),
            )
        }.getOrNull()
    }

    @Synchronized
    fun saveState(state: State) {
        val plain = JSONObject()
            .put("pkcs8_pem", state.pkcs8Pem)
            .put("android_public_key", state.androidPublicKey)
            .put("paired", state.paired)
            .toString()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, secretKey())
        val envelope = JSONObject()
            .put("iv", Base64.encodeToString(cipher.iv, Base64.NO_WRAP))
            .put("data", Base64.encodeToString(cipher.doFinal(plain.toByteArray(Charsets.UTF_8)), Base64.NO_WRAP))
        val out = file.startWrite()
        try {
            out.write(envelope.toString().toByteArray(Charsets.UTF_8))
            file.finishWrite(out)
        } catch (err: Exception) {
            file.failWrite(out)
            throw err
        }
    }

    @Synchronized
    fun clear() {
        file.delete()
        runCatching {
            val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            if (ks.containsAlias(alias)) ks.deleteEntry(alias)
        }
    }

    private fun secretKey(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(alias, null) as? SecretKey)?.let { return it }
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").apply {
            init(
                KeyGenParameterSpec.Builder(
                    alias,
                    KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
                )
                    .setKeySize(256)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setRandomizedEncryptionRequired(true)
                    .build(),
            )
        }.generateKey()
    }

    data class State(
        val pkcs8Pem: String,
        val androidPublicKey: String,
        val paired: Boolean,
    )
}
