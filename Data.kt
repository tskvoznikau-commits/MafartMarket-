package com.mafart.store

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue

enum class Kind { APP, GAME }
enum class Btn { DL, BUY }          // DL = «Скачать», BUY = «Купить»
enum class Tab { TODAY, GAMES, APPS, SEARCH, PROFILE }
enum class Screen { AUTH, LANG, STORE }

const val ROWS = 3   // рядов на вкладке
const val PER = 4    // карточек в ряду (ряд листается вбок)

data class AppItem(
    val name: String = "",
    val sub: String = "",
    val emoji: String = "",
    val color: Long = 0xFFFFFFFF,
    val btn: Btn = Btn.DL,
    val price: String? = null,
    val kind: Kind = Kind.APP,
    val logo: Boolean = false,
    val empty: Boolean = false,
    // из каталога (Go-сервер -> C# + ИИ)
    val id: String = "",
    val iconUrl: String = "",
    val desc: Map<String, String> = emptyMap(),
    val screenshots: List<String> = emptyList(),
    val rating: Double? = null,
    val age: String? = null,
    val androidUrl: String? = null,
    val pkg: String = "",
    val sha256: String = "",      // хеш APK: по нему сервер выдаёт ссылку, и им же проверяется скачанный файл
    val size: Long = 0,
    val versionName: String = "",
    val versionCode: Long = 0,    // код версии в каталоге: если он больше установленного — показываем «Обновить»
    val whatsNew: String = "",   // «что изменилось» в последней версии
)

/**
 * Добавляйте приложения сюда. Пример:
 * AppItem(name = "Название", sub = "Подпись", emoji = "🎧", color = 0xFFC9D4FF, btn = Btn.BUY, price = "$2.99", kind = Kind.APP)
 * logo = true — ваш логотип вместо эмодзи.
 */
var APPS: List<AppItem> by mutableStateOf(listOf())   // заполняется из Api.loadCatalog()

fun itemFor(key: String): AppItem {
    key.toIntOrNull()?.let { APPS.getOrNull(it) }?.let { return it }
    val n = key.removePrefix("e").toIntOrNull() ?: 0
    return AppItem(empty = true, btn = Btn.DL)   // «Купить» пока отключена; вернуть: btn = if (n % 2 == 1) Btn.BUY else Btn.DL
}

fun btnRes(lang: String, b: Btn): Int = if (b == Btn.DL) when (lang) {
    "ru" -> R.drawable.dl_ru; "en" -> R.drawable.dl_en; "fr" -> R.drawable.dl_fr; "es" -> R.drawable.dl_es
    "de" -> R.drawable.dl_de; "it" -> R.drawable.dl_it; "zh" -> R.drawable.dl_zh; "ja" -> R.drawable.dl_ja
    else -> R.drawable.dl_ko
} else when (lang) {
    "ru" -> R.drawable.by_ru; "en" -> R.drawable.by_en; "fr" -> R.drawable.by_fr; "es" -> R.drawable.by_es
    "de" -> R.drawable.by_de; "it" -> R.drawable.by_it; "zh" -> R.drawable.by_zh; "ja" -> R.drawable.by_ja
    else -> R.drawable.by_ko
}

/** Код установленной версии пакета или null, если приложение не установлено. */
fun installedCode(ctx: android.content.Context, pkg: String): Long? = try {
    val pi = ctx.packageManager.getPackageInfo(pkg, 0)
    if (android.os.Build.VERSION.SDK_INT >= 28) pi.longVersionCode else @Suppress("DEPRECATION") pi.versionCode.toLong()
} catch (e: Exception) { null }
