package com.mafart.studio

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.net.Uri
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.core.content.pm.PackageInfoCompat
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.credentials.CreatePasswordRequest
import androidx.credentials.CredentialManager
import androidx.credentials.GetCredentialRequest
import androidx.credentials.GetPasswordOption
import androidx.credentials.PasswordCredential
import coil.compose.AsyncImage
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

val Blue = Color(0xFF0028FF)
val Mut = Color(0xFF7A85A3)
val LANGS = listOf("ru" to "Русский", "en" to "English", "fr" to "Français", "es" to "Español", "de" to "Deutsch",
    "it" to "Italiano", "zh" to "中文", "ja" to "日本語", "ko" to "한국어")

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent { MaterialTheme(colorScheme = lightColorScheme(primary = Blue)) { Surface(Modifier.fillMaxSize()) { StudioApp(this) } } }
    }
}

// ---------- «Пароли Google»: ключ аккаунта сохраняется туда и подставляется на другом телефоне ----------
suspend fun savePassword(act: Activity, accountId: String, key: String) {
    try { CredentialManager.create(act).createCredential(act, CreatePasswordRequest(accountId, key)) } catch (_: Exception) {}
}

suspend fun pickPassword(act: Activity): String? = try {
    val r = CredentialManager.create(act).getCredential(act, GetCredentialRequest(listOf(GetPasswordOption())))
    (r.credential as? PasswordCredential)?.password
} catch (_: Exception) { null }

@Composable
fun StudioApp(act: Activity) {
    val sp = LocalContext.current.getSharedPreferences("studio", Context.MODE_PRIVATE)
    val scope = rememberCoroutineScope()
    var screen by remember { mutableStateOf("boot") }        // boot | login | main | edit
    var tab by remember { mutableIntStateOf(0) }             // 0 = Выложить, 1 = Сохранённые
    var formKey by remember { mutableIntStateOf(0) }         // новая пустая форма после публикации
    var apps by remember { mutableStateOf<List<AppRow>>(emptyList()) }
    var editing by remember { mutableStateOf<AppRow?>(null) }
    var err by remember { mutableStateOf("") }

    suspend fun reload() { apps = StudioApi.apps() }
    fun logout() { sp.edit().remove("token").apply(); StudioApi.token = ""; screen = "login" }
    fun finished() { scope.launch { try { reload() } catch (_: Exception) {}; formKey++; tab = 1; screen = "main" } }

    LaunchedEffect(Unit) {
        StudioApi.token = sp.getString("token", "") ?: ""
        screen = try { if (StudioApi.token.isEmpty()) "login" else { reload(); "main" } } catch (e: Exception) { "login" }
    }
    fun entered() { sp.edit().putString("token", StudioApi.token).apply(); scope.launch { try { reload(); tab = 0; screen = "main" } catch (e: Exception) { err = e.message ?: "" } } }

    when (screen) {
        "boot" -> Box(Modifier.fillMaxSize(), Alignment.Center) { CircularProgressIndicator() }
        "login" -> LoginScreen(act, onDone = { entered() })
        "edit" -> Box(Modifier.navigationBarsPadding()) { EditorScreen(editing, onBack = { screen = "main" }, onDone = { finished() }) }
        else -> Column(Modifier.fillMaxSize()) {
            Box(Modifier.weight(1f)) {
                if (tab == 0) key(formKey) { EditorScreen(null, onBack = null, onDone = { finished() }) }
                else AppsScreen(apps, err, onEdit = { editing = it; screen = "edit" }, onLogout = { logout() })
            }
            NavigationBar {
                NavigationBarItem(tab == 0, { tab = 0 }, { Text("⬆") }, label = { Text("Выложить") })
                NavigationBarItem(tab == 1, { tab = 1 }, { Text("☰") }, label = { Text("Сохранённые (${apps.size})") })
            }
        }
    }
}

@Composable
fun LoginScreen(act: Activity, onDone: () -> Unit) {
    val scope = rememberCoroutineScope()
    val ctx = LocalContext.current
    var key by remember { mutableStateOf("") }
    var err by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var newKey by remember { mutableStateOf<String?>(null) }

    fun doLogin(k: String) = scope.launch {
        busy = true; err = ""
        try { StudioApi.login(k); onDone() } catch (e: ApiError) { err = if (e.code == 401) "Ключ не найден" else e.message ?: "" } catch (e: Exception) { err = "Нет связи с сервером" }
        busy = false
    }

    Column(Modifier.fillMaxSize().statusBarsPadding().verticalScroll(rememberScrollState()).padding(24.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
        Spacer(Modifier.height(24.dp))
        Image(painterResource(R.drawable.studio_logo), null, Modifier.size(96.dp))
        Text("Mafart Studio", fontSize = 32.sp, fontWeight = FontWeight.ExtraBold)
        Text("Кабинет разработчика: выкладывайте свои приложения в Mafart store.", color = Mut)
        Button({ scope.launch { pickPassword(act)?.let { doLogin(it) } ?: run { err = "В паролях ничего не нашлось" } } }, Modifier.fillMaxWidth(), enabled = !busy) { Text("Войти с ключом из паролей") }
        OutlinedTextField(key, { key = it }, Modifier.fillMaxWidth(), label = { Text("Ключ аккаунта") }, singleLine = true)
        Button({ doLogin(key) }, Modifier.fillMaxWidth(), enabled = !busy && key.isNotBlank()) { Text("Войти") }
        if (err.isNotEmpty()) Text(err, color = Color(0xFFC0152F))
        HorizontalDivider()
        OutlinedButton({
            scope.launch {
                busy = true; err = ""
                try { val (k, id) = StudioApi.register(); savePassword(act, id, k); newKey = k } catch (e: Exception) { err = "Не удалось создать аккаунт: ${e.message}" }
                busy = false
            }
        }, Modifier.fillMaxWidth(), enabled = !busy) { Text("Создать аккаунт") }
        Text("Пароль не придумывается: сервер выдаёт длинный уникальный ключ, и телефон предложит сохранить его в «Пароли». На другом устройстве выберите его там — и аккаунт найдётся.", color = Mut, fontSize = 13.sp)
    }

    newKey?.let { k ->
        AlertDialog(onDismissRequest = {}, title = { Text("Ваш ключ аккаунта") },
            text = { Text("$k\n\nСохраните его: он показывается один раз, восстановить его нельзя. Если телефон предложил сохранить ключ в «Пароли» — согласитесь.") },
            confirmButton = { TextButton({ newKey = null; onDone() }) { Text("Я сохранил") } },
            dismissButton = { TextButton({ (ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager).setPrimaryClip(ClipData.newPlainText("key", k)) }) { Text("Копировать") } })
    }
}

@Composable
fun AppsScreen(apps: List<AppRow>, err: String, onEdit: (AppRow) -> Unit, onLogout: () -> Unit) {
    Column(Modifier.fillMaxSize().statusBarsPadding().padding(20.dp)) {
        Row(Modifier.fillMaxWidth(), Arrangement.SpaceBetween, Alignment.CenterVertically) {
            Text("Сохранённые", fontSize = 26.sp, fontWeight = FontWeight.ExtraBold)
            TextButton(onLogout) { Text("Выйти") }
        }
        if (err.isNotEmpty()) Text(err, color = Color(0xFFC0152F))
        if (apps.isEmpty()) Text("Здесь появятся ваши приложения после публикации. Их можно менять: описание, иконку, скриншоты и выпускать новые версии.", color = Mut, modifier = Modifier.padding(top = 12.dp))
        Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            apps.forEach { a ->
                Row(Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).clickable { onEdit(a) }.padding(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    AsyncImage(a.iconUrl, null, Modifier.size(56.dp).clip(RoundedCornerShape(14.dp)))
                    Column(Modifier.padding(start = 12.dp)) {
                        Text(a.title, fontWeight = FontWeight.Bold)
                        Text("версия ${a.version} · ${a.pkg}", color = Mut, fontSize = 12.sp)
                    }
                }
            }
        }
    }
}

class Ask(val title: String, val summary: JSONObject?, val answer: CompletableDeferred<Boolean>)

@Composable
fun EditorScreen(existing: AppRow?, onBack: (() -> Unit)?, onDone: () -> Unit) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var title by remember { mutableStateOf(existing?.title ?: "") }
    var desc by remember { mutableStateOf(existing?.description ?: "") }
    var lang by remember { mutableStateOf(existing?.lang ?: "ru") }
    var kind by remember { mutableStateOf(existing?.kind ?: "app") }
    var apk by remember { mutableStateOf<Uri?>(null) }
    var apkFile by remember { mutableStateOf<File?>(null) }
    var apkVer by remember { mutableStateOf("") }
    var notes by remember { mutableStateOf("") }
    var icon by remember { mutableStateOf<Uri?>(null) }
    var shots by remember { mutableStateOf<List<Uri>>(emptyList()) }
    var status by remember { mutableStateOf("") }
    var progress by remember { mutableStateOf<Float?>(null) }
    var busy by remember { mutableStateOf(false) }
    var ask by remember { mutableStateOf<Ask?>(null) }

    val pickApk = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { u ->
        apk = u; apkVer = ""; apkFile = null
        if (u != null) scope.launch {
            val f = withContext(Dispatchers.IO) {
                File(ctx.cacheDir, "upload.apk").also { out -> ctx.contentResolver.openInputStream(u)!!.use { i -> out.outputStream().use { o -> i.copyTo(o) } } }
            }
            val info = ctx.packageManager.getPackageArchiveInfo(f.path, 0)
            if (info == null) { apk = null; apkVer = "Это не APK-файл" }
            else { apkFile = f; apkVer = "Версия из APK: ${info.versionName} (код ${PackageInfoCompat.getLongVersionCode(info)})\n${info.packageName}" }
        }
    }
    val pickIcon = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { icon = it }
    val pickShots = rememberLauncherForActivityResult(ActivityResultContracts.GetMultipleContents()) { shots = it.take(8) }

    fun readImage(u: Uri): ByteArray {
        val b = ctx.contentResolver.openInputStream(u)!!.use { it.readBytes() }
        require(b.size <= 4 * 1024 * 1024) { "Картинка больше 4 МБ" }
        return b
    }

    fun publish() = scope.launch {
        busy = true; progress = null
        try {
            require(title.isNotBlank() && desc.isNotBlank()) { "Заполните название и описание" }
            status = "Загружаю иконку и скриншоты…"
            val iconName = icon?.let { u -> withContext(Dispatchers.IO) { StudioApi.asset(readImage(u)) } } ?: existing?.icon ?: error("Выберите иконку")
            val shotNames = if (shots.isNotEmpty()) shots.map { u -> withContext(Dispatchers.IO) { StudioApi.asset(readImage(u)) } } else existing?.shots ?: emptyList()
            val listing = JSONObject().put("title", title.trim()).put("kind", kind).put("lang", lang).put("description", desc.trim())
                .put("icon", iconName).put("screenshots", JSONArray(shotNames))

            val apkUri = apk
            if (apkUri == null) {                                   // без нового APK — только правка карточки
                StudioApi.editListing(existing?.pkg ?: error("Выберите APK"), listing)
                status = "Описание сохранено. Переводы обновятся через минуту."
                onDone(); return@launch
            }
            status = "Проверяю файл…"
            val f = apkFile ?: error("Файл ещё читается, подождите секунду")
            val pkg = ctx.packageManager.getPackageArchiveInfo(f.path, 0)?.packageName ?: error("Это не APK-файл")
            if (existing != null && existing.pkg != pkg) error("Это другое приложение ($pkg), а не ${existing.pkg}")

            val id = StudioApi.startUpload(pkg, listing, notes.trim())
            status = "Загружаю APK…"
            StudioApi.putApk(id, f) { progress = it }
            progress = null; status = "Сервер проверяет приложение…"
            StudioApi.complete(id)

            var st = StudioApi.status(id)
            var tries = 0
            while (st.getString("state") in listOf("UPLOADED", "VALIDATING") && tries++ < 300) { delay(1000); st = StudioApi.status(id) }
            if (st.getString("state") == "AWAITING_CONSENT") {
                val ans = CompletableDeferred<Boolean>()
                ask = Ask(title, st.optJSONObject("summary"), ans)
                val yes = ans.await(); ask = null
                st = StudioApi.consent(id, yes)
            }
            status = when (st.getString("state")) {
                "PUBLISHED" -> "Готово: приложение в Mafart store."
                "REVIEW" -> "Нужна ручная проверка (опасные разрешения). Ваше согласие записано, приложение появится после проверки."
                "REJECTED", "FAILED" -> "Не принято: " + (st.optJSONArray("errors")?.let { a -> (0 until a.length()).joinToString { a.getJSONObject(it).getString("code") } } ?: "")
                else -> "Статус: " + st.getString("state")
            }
            if (st.getString("state") == "PUBLISHED") onDone()
        } catch (e: IllegalArgumentException) { status = e.message ?: "" }
        catch (e: IllegalStateException) { status = e.message ?: "" }
        catch (e: Exception) { status = "Ошибка: ${e.message}" }
        busy = false
    }

    Column(Modifier.fillMaxSize().statusBarsPadding().navigationBarsPadding().imePadding().verticalScroll(rememberScrollState()).padding(20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Row(Modifier.fillMaxWidth(), Arrangement.SpaceBetween, Alignment.CenterVertically) {
            Text(if (existing == null) "Новое приложение" else existing.title, fontSize = 24.sp, fontWeight = FontWeight.ExtraBold)
            if (onBack != null) TextButton(onBack, enabled = !busy) { Text("Назад") }
        }
        OutlinedTextField(title, { title = it }, Modifier.fillMaxWidth(), label = { Text("Название") }, singleLine = true)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilterChip(kind == "app", { kind = "app" }, { Text("Приложение") })
            FilterChip(kind == "game", { kind = "game" }, { Text("Игра") })
        }
        Text("Язык описания (на остальные 8 переведёт ИИ):", color = Mut, fontSize = 13.sp)
        Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            LANGS.forEach { (c, n) -> FilterChip(lang == c, { lang = c }, { Text(n) }) }
        }
        OutlinedTextField(desc, { desc = it }, Modifier.fillMaxWidth().heightIn(min = 120.dp), label = { Text("Описание") })
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            val iconModel: Any? = icon ?: existing?.iconUrl
            if (iconModel != null) AsyncImage(iconModel, null, Modifier.size(64.dp).clip(RoundedCornerShape(14.dp)))
            OutlinedButton({ pickIcon.launch("image/*") }) { Text(if (iconModel == null) "Выбрать иконку" else "Сменить иконку") }
        }
        OutlinedButton({ pickShots.launch("image/*") }) { Text(if (shots.isEmpty()) "Скриншоты (до 8)" else "Выбрано скриншотов: ${shots.size}") }
        Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            shots.forEach { AsyncImage(it, null, Modifier.height(120.dp).clip(RoundedCornerShape(10.dp))) }
        }
        OutlinedButton({ pickApk.launch(arrayOf("application/vnd.android.package-archive", "application/octet-stream")) }) {
            Text(if (apk == null) (if (existing == null) "Выбрать APK" else "Новая версия (APK)") else "APK выбран")
        }
        if (apkVer.isNotEmpty()) Text(apkVer, color = Mut, fontSize = 13.sp)
        Text("Номер версии задаётся при сборке APK; сервер следит, чтобы он каждый раз рос.", color = Mut, fontSize = 12.sp)
        if (apk != null || existing == null) OutlinedTextField(notes, { notes = it }, Modifier.fillMaxWidth().heightIn(min = 80.dp),
            label = { Text(if (existing == null) "Что в этой версии (необязательно)" else "Что изменилось в новой версии") })
        existing?.history?.takeIf { it.isNotEmpty() }?.let { h ->
            Text("История версий", fontWeight = FontWeight.Bold)
            h.forEach { v -> Text("${v.name} (${v.code})" + if (v.notes.isNotBlank()) " — ${v.notes}" else "", color = Mut, fontSize = 13.sp) }
        }
        progress?.let { LinearProgressIndicator(progress = { it }, Modifier.fillMaxWidth()) }
        if (status.isNotEmpty()) Text(status, color = if (status.startsWith("Не принято") || status.startsWith("Ошибка")) Color(0xFFC0152F) else Mut)
        Button({ publish() }, Modifier.fillMaxWidth(), enabled = !busy) {
            Text(when { existing == null -> "Опубликовать"; apk != null -> "Выпустить новую версию"; else -> "Сохранить описание" })
        }
    }

    ask?.let { a ->
        val s = a.summary
        val perms = s?.optJSONArray("permissions")?.let { p -> (0 until p.length()).joinToString("\n") { "• " + p.getString(it).substringAfterLast('.') } }.orEmpty().ifEmpty { "нет" }
        AlertDialog(onDismissRequest = {}, title = { Text("Выложить «${a.title}» в Mafart store?") },
            text = { Text("Пакет: ${s?.optString("pkg")}\nВерсия: ${s?.optString("version_name")} (${s?.optLong("version_code")})\nРазрешения:\n$perms\n\nПосле «Да» приложение станет доступно всем пользователям маркета.") },
            confirmButton = { TextButton({ a.answer.complete(true) }) { Text("Да, разрешаю") } },
            dismissButton = { TextButton({ a.answer.complete(false) }) { Text("Нет") } })
    }
}
