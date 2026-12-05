package com.mafart.store

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.math.BigInteger
import java.net.HttpURLConnection
import java.net.URL
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.UUID

/**
 * Устройство получает НЕИЗВЛЕКАЕМЫЙ ключ в Android Keystore и подписывает им каждый запрос (DPoP, ES256).
 * Украденный токен без этого ключа бесполезен. Протокол — тот же, что проверяет Go-сервер (verifyDPoP).
 */
object DeviceAuth {
    private const val ALIAS = "mafart_device_key"
    private lateinit var ctx: Context
    fun init(c: Context) { ctx = c.applicationContext }
    private val sp get() = ctx.getSharedPreferences("mafart_device", Context.MODE_PRIVATE)

    private fun privateKey(): java.security.PrivateKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        if (!ks.containsAlias(ALIAS)) {
            KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore").apply {
                initialize(
                    KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
                        .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                        .setDigests(KeyProperties.DIGEST_SHA256).build()
                )
            }.generateKeyPair()
        }
        return ks.getKey(ALIAS, null) as java.security.PrivateKey
    }

    private fun publicKey(): ECPublicKey =
        (KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.getCertificate(ALIAS).publicKey) as ECPublicKey

    private fun b64(b: ByteArray) = Base64.encodeToString(b, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)

    private fun fixed32(v: BigInteger): ByteArray {
        val b = v.toByteArray()
        return when {
            b.size == 32 -> b
            b.size > 32 -> b.copyOfRange(b.size - 32, b.size)      // убрать ведущий нуль знака
            else -> ByteArray(32 - b.size) + b
        }
    }

    private fun jwk(): JSONObject {
        privateKey()
        val w = publicKey().w
        return JSONObject().put("kty", "EC").put("crv", "P-256").put("x", b64(fixed32(w.affineX))).put("y", b64(fixed32(w.affineY)))
    }

    /** Java отдаёт подпись в DER; JOSE требует r||s по 32 байта. */
    private fun derToRaw(der: ByteArray): ByteArray {
        var i = 2; if (der[1].toInt() and 0x80 != 0) i += (der[1].toInt() and 0x7f)
        fun readInt(): ByteArray { val len = der[i + 1].toInt() and 0xff; val v = der.copyOfRange(i + 2, i + 2 + len); i += 2 + len; return v }
        val r = BigInteger(1, readInt()); val s = BigInteger(1, readInt())
        return fixed32(r) + fixed32(s)
    }

    private fun proof(method: String, url: String, access: String?): String {
        val header = JSONObject().put("typ", "dpop+jwt").put("alg", "ES256").put("jwk", jwk())
        val claims = JSONObject().put("htm", method).put("htu", url).put("iat", System.currentTimeMillis() / 1000).put("jti", UUID.randomUUID().toString())
        if (access != null) claims.put("ath", b64(MessageDigest.getInstance("SHA-256").digest(access.toByteArray())))
        val input = b64(header.toString().toByteArray()) + "." + b64(claims.toString().toByteArray())
        val sig = Signature.getInstance("SHA256withECDSA").apply { initSign(privateKey()); update(input.toByteArray()) }.sign()
        return input + "." + b64(derToRaw(sig))
    }

    private fun call(method: String, path: String, body: String?, access: String?): Pair<Int, String> {
        val c = URL(BASE_URL + path).openConnection() as HttpURLConnection
        c.requestMethod = method; c.connectTimeout = 10000; c.readTimeout = 20000
        c.setRequestProperty("DPoP", proof(method, BASE_URL + path, access))
        if (access != null) c.setRequestProperty("Authorization", "DPoP $access")
        if (body != null) { c.doOutput = true; c.setRequestProperty("Content-Type", "application/json"); c.outputStream.use { it.write(body.toByteArray()) } }
        val code = c.responseCode
        return code to ((if (code < 400) c.inputStream else c.errorStream)?.bufferedReader()?.use { it.readText() } ?: "")
    }

    private fun save(text: String): String {
        val j = JSONObject(text)
        sp.edit().putString("access", j.getString("access_token")).putString("refresh", j.getString("refresh_token")).apply()
        return j.getString("access_token")
    }

    private fun enroll(): String? {
        val (code, text) = call("POST", "/v1/devices/enroll", JSONObject().put("jwk", jwk()).toString(), null)
        return if (code == 200) save(text) else null
    }

    private fun refresh(): String? {
        val r = sp.getString("refresh", null) ?: return null
        val (code, text) = call("POST", "/v1/token", JSONObject().put("refresh_token", r).toString(), null)
        return if (code == 200) save(text) else null
    }

    /** Ссылка на скачивание APK с этим хешем (действует 15 минут) или null. */
    suspend fun authorizeDownload(sha256: String): String? = withContext(Dispatchers.IO) {
        val body = JSONObject().put("artifact_sha256", sha256).toString()
        var access = sp.getString("access", null) ?: enroll() ?: return@withContext null
        var (code, text) = call("POST", "/v1/downloads/authorize", body, access)
        if (code == 401) {   // токен истёк: обновить, а если не вышло — зарегистрировать устройство заново
            access = refresh() ?: enroll() ?: return@withContext null
            call("POST", "/v1/downloads/authorize", body, access).let { code = it.first; text = it.second }
        }
        if (code == 200) JSONObject(text).getString("url") else null
    }
}
