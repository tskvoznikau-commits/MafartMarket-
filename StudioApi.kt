package com.mafart.studio

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.URL

/** Адрес Go-сервера (10.0.2.2 — «компьютер» для эмулятора). В продакшене — https. */
const val BASE_URL = "http://10.0.2.2:8080"

class ApiError(val code: Int, message: String) : Exception(message)

data class Ver(val name: String, val code: Long, val notes: String)

data class AppRow(val pkg: String, val title: String, val kind: String, val lang: String, val description: String,
                  val icon: String, val iconUrl: String, val shots: List<String>, val version: String, val history: List<Ver>)

object StudioApi {
    @Volatile var token: String = ""

    private fun open(method: String, path: String, ctype: String?): HttpURLConnection {
        val c = URL(BASE_URL + path).openConnection() as HttpURLConnection
        c.requestMethod = method; c.connectTimeout = 10000; c.readTimeout = 60000
        if (token.isNotEmpty()) c.setRequestProperty("Authorization", "Bearer $token")
        if (ctype != null) c.setRequestProperty("Content-Type", ctype)
        return c
    }

    private fun finish(c: HttpURLConnection): String {
        val code = c.responseCode
        val text = (if (code < 400) c.inputStream else c.errorStream)?.bufferedReader()?.use { it.readText() } ?: ""
        if (code >= 400) throw ApiError(code, text.ifBlank { "HTTP $code" })
        return text
    }

    private suspend fun send(method: String, path: String, body: ByteArray? = null, ctype: String = "application/json"): String =
        withContext(Dispatchers.IO) {
            val c = open(method, path, ctype)
            if (body != null) { c.doOutput = true; c.outputStream.use { it.write(body) } }
            finish(c)
        }

    private suspend fun json(method: String, path: String, body: JSONObject? = null) = send(method, path, body?.toString()?.toByteArray())

    /** Сервер сам выдаёт длинный ключ; он же — пароль аккаунта. Возвращает (ключ, id аккаунта). */
    suspend fun register(): Pair<String, String> {
        val j = JSONObject(json("POST", "/v1/studio/register")); token = j.getString("token")
        return j.getString("key") to j.getString("account_id")
    }

    suspend fun login(key: String) { token = JSONObject(json("POST", "/v1/studio/login", JSONObject().put("key", key))).getString("token") }

    suspend fun asset(bytes: ByteArray): String = JSONObject(send("PUT", "/v1/studio/assets", bytes, "application/octet-stream")).getString("asset")

    suspend fun apps(): List<AppRow> {
        val a = JSONArray(json("GET", "/v1/studio/apps"))
        return (0 until a.length()).map {
            val o = a.getJSONObject(it); val s = o.optJSONArray("screenshots") ?: JSONArray()
            AppRow(o.getString("pkg"), o.getString("title"), o.optString("kind", "app"), o.optString("lang", "ru"), o.optString("description"),
                o.getString("icon"), o.optString("icon_url"), (0 until s.length()).map { i -> s.getString(i) }, o.optString("version_name"),
                (o.optJSONArray("history") ?: JSONArray()).let { h -> (0 until h.length()).map { i -> h.getJSONObject(i).let { v -> Ver(v.optString("name"), v.optLong("code"), v.optString("notes")) } } })
        }
    }

    suspend fun startUpload(pkg: String, listing: JSONObject, notes: String): String =
        JSONObject(json("POST", "/v1/studio/uploads", JSONObject().put("pkg", pkg).put("notes", notes).put("listing", listing))).getString("upload_id")

    suspend fun putApk(id: String, f: File, onProgress: (Float) -> Unit) = withContext(Dispatchers.IO) {
        val c = open("PUT", "/v1/dev/uploads/$id", "application/octet-stream")
        c.doOutput = true; c.setFixedLengthStreamingMode(f.length())
        c.outputStream.use { out -> f.inputStream().use { ins ->
            val buf = ByteArray(64 * 1024); var sent = 0L
            while (true) { val n = ins.read(buf); if (n < 0) break; out.write(buf, 0, n); sent += n; onProgress(sent.toFloat() / f.length()) }
        } }
        finish(c)
    }

    suspend fun complete(id: String) { json("POST", "/v1/dev/uploads/$id/complete") }
    suspend fun status(id: String) = JSONObject(json("GET", "/v1/dev/uploads/$id"))
    suspend fun consent(id: String, yes: Boolean) = JSONObject(json("POST", "/v1/studio/uploads/$id/consent", JSONObject().put("accepted", yes)))
    suspend fun editListing(pkg: String, listing: JSONObject) { json("PUT", "/v1/studio/apps/$pkg/listing", listing) }
}
