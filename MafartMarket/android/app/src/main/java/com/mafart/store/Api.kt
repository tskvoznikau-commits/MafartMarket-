package com.mafart.store

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

/** Адрес Go-сервера. ДОЛЖЕН совпадать с флагом -public-url сервера (DPoP подписывает адрес запроса). 10.0.2.2 — «компьютер» для эмулятора. */
const val BASE_URL = "http://10.0.2.2:8080"

object Api {
    /** GET /v1/catalog/apps (Go-шлюз -> C#-каталог с ИИ). null — сервер недоступен. */
    suspend fun loadCatalog(): List<AppItem>? = withContext(Dispatchers.IO) {
        try {
            val c = URL("$BASE_URL/v1/catalog/apps").openConnection() as HttpURLConnection
            c.connectTimeout = 8000; c.readTimeout = 15000
            if (c.responseCode != 200) return@withContext null
            parse(JSONArray(c.inputStream.bufferedReader().use { it.readText() }))
        } catch (e: Exception) { null }
    }

    private fun parse(a: JSONArray): List<AppItem> = (0 until a.length()).map { i ->
        val o = a.getJSONObject(i)
        val d = o.optJSONObject("desc") ?: JSONObject()
        val shots = o.optJSONArray("screenshots") ?: JSONArray()
        AppItem(
            id = o.optString("id"),
            name = o.optString("name"),
            sub = o.optString("sub"),
            iconUrl = o.optString("iconUrl"),
            btn = Btn.DL,      // «Купить» пока отключена: оплаты нет, только «Скачать». Вернуть: if (o.optString("btn") == "buy") Btn.BUY else Btn.DL
            price = null,      // цену тоже не показываем, пока нет оплаты. Вернуть: o.optString("price").ifEmpty { null }
            kind = if (o.optString("kind") == "game") Kind.GAME else Kind.APP,
            desc = d.keys().asSequence().associateWith { d.optString(it) },
            screenshots = (0 until shots.length()).map { shots.getString(it) },
            rating = if (o.has("rating") && !o.isNull("rating")) o.getDouble("rating") else null,
            age = o.optString("age").ifEmpty { null },
            androidUrl = o.optString("androidUrl").ifEmpty { null },
            pkg = o.optString("pkg"), sha256 = o.optString("sha256"), size = o.optLong("size"), versionName = o.optString("versionName"), versionCode = o.optLong("versionCode"), whatsNew = o.optString("whatsNew"),
        )
    }
}
