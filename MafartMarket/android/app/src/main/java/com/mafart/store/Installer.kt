package com.mafart.store

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageInstaller
import androidx.core.content.ContextCompat
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest

/** Скачать APK с сервера, сверить SHA-256, установить через системный установщик. Возвращает null или текст ошибки. */
object Installer {
    private const val ACTION = "com.mafart.store.INSTALL_RESULT"
    private val waiting = mutableMapOf<Int, CompletableDeferred<String?>>()
    private var registered = false

    private fun ensureReceiver(ctx: Context) {
        if (registered) return
        registered = true
        ContextCompat.registerReceiver(ctx, object : BroadcastReceiver() {
            override fun onReceive(c: Context, i: Intent) {
                val id = i.getIntExtra(PackageInstaller.EXTRA_SESSION_ID, -1)
                when (i.getIntExtra(PackageInstaller.EXTRA_STATUS, -1)) {
                    PackageInstaller.STATUS_PENDING_USER_ACTION -> {      // системное окно «Установить?»
                        @Suppress("DEPRECATION") val ask = i.getParcelableExtra<Intent>(Intent.EXTRA_INTENT)
                        ask?.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)?.let { c.startActivity(it) }
                    }
                    PackageInstaller.STATUS_SUCCESS -> waiting.remove(id)?.complete(null)
                    else -> waiting.remove(id)?.complete(i.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE) ?: "Установка не удалась")
                }
            }
        }, IntentFilter(ACTION), ContextCompat.RECEIVER_NOT_EXPORTED)
    }

    suspend fun downloadAndInstall(ctx0: Context, item: AppItem, onProgress: (Float) -> Unit): String? {
        val ctx = ctx0.applicationContext
        val url = DeviceAuth.authorizeDownload(item.sha256) ?: return "Сервер не разрешил скачивание"
        val file = File(ctx.cacheDir, "dl_${item.sha256}.apk")
        try {
            val err = withContext(Dispatchers.IO) { download(url, file, item, onProgress) }
            if (err != null) return err
            return install(ctx, file)
        } catch (e: Exception) {
            return "Ошибка: ${e.message}"
        } finally { file.delete() }
    }

    private fun download(url: String, file: File, item: AppItem, onProgress: (Float) -> Unit): String? {
        val c = URL(url).openConnection() as HttpURLConnection
        c.connectTimeout = 10000; c.readTimeout = 30000
        if (c.responseCode != 200) return "Не удалось скачать (${c.responseCode})"
        val total = (c.contentLengthLong.takeIf { it > 0 } ?: item.size).coerceAtLeast(1)
        val md = MessageDigest.getInstance("SHA-256")
        c.inputStream.use { ins -> file.outputStream().use { out ->
            val buf = ByteArray(64 * 1024); var got = 0L
            while (true) {
                val n = ins.read(buf); if (n < 0) break
                out.write(buf, 0, n); md.update(buf, 0, n); got += n
                onProgress(minOf(99f, got * 100f / total))
            }
        } }
        val hash = md.digest().joinToString("") { "%02x".format(it) }
        return if (hash.equals(item.sha256, ignoreCase = true)) null else "Файл повреждён или подменён: хеш не совпал"
    }

    private suspend fun install(ctx: Context, file: File): String? {
        ensureReceiver(ctx)
        val pi = ctx.packageManager.packageInstaller
        val id = pi.createSession(PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL))
        val done = CompletableDeferred<String?>()
        waiting[id] = done
        withContext(Dispatchers.IO) {
            pi.openSession(id).use { s ->
                file.inputStream().use { ins -> s.openWrite("app.apk", 0, file.length()).use { out -> ins.copyTo(out); s.fsync(out) } }
                val pending = PendingIntent.getBroadcast(ctx, id, Intent(ACTION).setPackage(ctx.packageName), PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE)
                s.commit(pending.intentSender)
            }
        }
        return done.await()
    }
}
