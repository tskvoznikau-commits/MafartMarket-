package com.mafart.store

import android.accounts.AccountManager
import android.content.Context
import android.os.Bundle

data class Account(val key: String, val name: String, val contact: String, val lang: String?)

const val ACCOUNT_TYPE = "com.mafart.store.account"

/** Телефон (8–15 цифр) или e-mail → имя аккаунта; иначе null. */
fun normContact(c: String): String? {
    val s = c.trim()
    if ('@' in s) return if (Regex("^\\S+@\\S+\\.\\S+$").matches(s)) s.lowercase() else null
    val d = s.filter { it.isDigit() }
    return if (d.length in 8..15) "+$d" else null
}

/**
 * Аккаунты хранятся в системном AccountManager: каждый вход — отдельный аккаунт «Mafart store»
 * в Настройки → Аккаунты. Пароль сохраняет сама система (доступен только этому приложению).
 */
class Accounts(ctx: Context) {
    private val am = AccountManager.get(ctx)
    private val sp = ctx.getSharedPreferences("mafart", Context.MODE_PRIVATE)

    private fun find(key: String) = am.getAccountsByType(ACCOUNT_TYPE).firstOrNull { it.name == key }
    private fun toAcc(a: android.accounts.Account) =
        Account(a.name, am.getUserData(a, "name") ?: a.name, a.name, am.getUserData(a, "lang")?.ifEmpty { null })

    fun register(name: String, key: String, pass: String): Pair<Account?, String?> {
        if (find(key) != null) return null to "Такой аккаунт уже есть — нажмите «Войти»."
        val acc = android.accounts.Account(key, ACCOUNT_TYPE)
        val ok = am.addAccountExplicitly(acc, pass, Bundle().apply { putString("name", name) })
        if (!ok) return null to "Не удалось сохранить аккаунт на устройстве."
        sp.edit().putString("mf_ses", key).apply()
        return toAcc(acc) to null
    }

    fun login(key: String, pass: String): Pair<Account?, String?> {
        val a = find(key) ?: return null to "Аккаунт не найден. Нажмите «Регистрация»."
        if (am.getPassword(a) != pass) return null to "Неверный пароль."
        sp.edit().putString("mf_ses", key).apply()
        return toAcc(a) to null
    }

    fun session(): Account? {
        val k = sp.getString("mf_ses", "") ?: ""
        if (k.isEmpty()) return null
        return find(k)?.let { toAcc(it) }
    }

    fun setLang(key: String, lang: String) { find(key)?.let { am.setUserData(it, "lang", lang) } }
    fun signOut() { sp.edit().putString("mf_ses", "").apply() }
}
