package com.mafart.store

import android.accounts.AccountAuthenticatorResponse
import android.accounts.AccountManager
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.lightColorScheme

class MainActivity : ComponentActivity() {
    private var authResponse: AccountAuthenticatorResponse? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        authResponse = intent.getParcelableExtra(AccountManager.KEY_ACCOUNT_AUTHENTICATOR_RESPONSE)
        DeviceAuth.init(this)
        enableEdgeToEdge()
        setContent {
            MaterialTheme(colorScheme = lightColorScheme(primary = Blue)) { MafartApp() }
        }
    }

    /** Если вход открыт из Настроек («Добавить аккаунт»), сообщаем системе результат и возвращаемся в Настройки. */
    fun reportAccount(a: Account) {
        val r = authResponse ?: return
        r.onResult(Bundle().apply {
            putString(AccountManager.KEY_ACCOUNT_NAME, a.key)
            putString(AccountManager.KEY_ACCOUNT_TYPE, ACCOUNT_TYPE)
        })
        authResponse = null
        finish()
    }
}
