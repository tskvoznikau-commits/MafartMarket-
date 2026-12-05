package com.mafart.store

import androidx.activity.compose.BackHandler
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.foundation.Image
import coil.compose.AsyncImage
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

sealed interface Dl {
    data class Loading(val p: Float) : Dl
    data object Done : Dl
}

class AppState(val acc: Accounts) {
    var screen by mutableStateOf(Screen.AUTH)
    var lang by mutableStateOf("ru")
    var user by mutableStateOf("")
    var contact by mutableStateOf("")
    var curKey by mutableStateOf<String?>(null)
    var tab by mutableStateOf(Tab.TODAY)
    var detail by mutableStateOf<String?>(null)
    var toast by mutableStateOf<String?>(null)
    val dl = mutableStateMapOf<String, Dl>()
    var rev by mutableStateOf(0)   // растёт, когда могло измениться, что установлено: пересчитываем «Скачать/Обновить/Открыть»

    fun enter(a: Account) { curKey = a.key; user = a.name; contact = a.contact; a.lang?.let { lang = it } }
    fun signOut() { acc.signOut(); curKey = null; user = ""; contact = ""; tab = Tab.TODAY; detail = null; screen = Screen.AUTH }
}

@Composable
fun MafartApp() {
    val ctx = LocalContext.current
    val st = remember {
        AppState(Accounts(ctx)).also { s ->
            s.acc.session()?.let { a -> s.enter(a); s.screen = if (a.lang != null) Screen.STORE else Screen.LANG }
        }
    }
    val scope = rememberCoroutineScope()
    LaunchedEffect(Unit) { Api.loadCatalog()?.let { APPS = it } }   // каталог с сервера; без сети остаётся прежний
    // Вернулись в Market (например, после системного окна установки): обновляем каталог и состояние кнопок
    DisposableEffect(ctx) {
        val act = ctx as? androidx.activity.ComponentActivity
        val obs = androidx.lifecycle.LifecycleEventObserver { _, e ->
            if (e == androidx.lifecycle.Lifecycle.Event.ON_RESUME) {
                st.rev++
                scope.launch { Api.loadCatalog()?.let { APPS = it } }
            }
        }
        act?.lifecycle?.addObserver(obs)
        onDispose { act?.lifecycle?.removeObserver(obs) }
    }
    val onGo: (String) -> Unit = { key ->
        val item = itemFor(key)
        if (!st.dl.containsKey(key) && item.sha256.isNotEmpty()) {
            st.dl[key] = Dl.Loading(0f)
            scope.launch {
                val err = Installer.downloadAndInstall(ctx, item) { p -> st.dl[key] = Dl.Loading(p) }
                st.dl.remove(key); if (err != null) st.toast = err else st.rev++   // успех: кнопка сама станет «Открыть»
            }
        }
    }
    LaunchedEffect(st.toast) { if (st.toast != null) { delay(1800); st.toast = null } }

    Box(Modifier.fillMaxSize()) {
        Image(painterResource(R.drawable.bg), null, Modifier.fillMaxSize(), contentScale = ContentScale.Crop)
        Box(Modifier.fillMaxSize().background(Brush.verticalGradient(listOf(Color(0xB8F5F9FF), Color(0xDBF5F9FF)))))
        when (st.screen) {
            Screen.AUTH -> AuthScreen(st)
            Screen.LANG -> LangScreen(st)
            Screen.STORE -> StoreScreen(st, onGo)
        }
        Box(Modifier.fillMaxSize().navigationBarsPadding().padding(bottom = 96.dp), Alignment.BottomCenter) {
            AnimatedVisibility(st.toast != null) {
                Text(st.toast ?: "", color = Color.White, fontWeight = FontWeight.Bold,
                    modifier = Modifier.clip(CircleShape).background(Ink).padding(horizontal = 20.dp, vertical = 12.dp))
            }
        }
    }
}

@Composable
fun Hero(logo: androidx.compose.ui.unit.Dp, title: String, sub: String?, titleSize: Int = 34) {
    Column(Modifier.fillMaxWidth().padding(top = 48.dp, bottom = 18.dp), horizontalAlignment = Alignment.CenterHorizontally) {
        Image(painterResource(R.drawable.ic_logo), null, Modifier.size(logo).clip(RoundedCornerShape(percent = 25)))
        Text(title, fontSize = titleSize.sp, fontWeight = FontWeight.ExtraBold, color = Ink, modifier = Modifier.padding(top = 18.dp, bottom = 4.dp))
        if (sub != null) Text(sub, color = Mut)
    }
}

@Composable
fun Field(v: String, ph: String, onChange: (String) -> Unit, kb: KeyboardType = KeyboardType.Text, pw: Boolean = false) {
    TextField(
        v, onChange, Modifier.fillMaxWidth(),
        placeholder = { Text(ph, color = Mut) }, singleLine = true,
        visualTransformation = if (pw) PasswordVisualTransformation() else VisualTransformation.None,
        keyboardOptions = KeyboardOptions(keyboardType = if (pw) KeyboardType.Password else kb),
        colors = TextFieldDefaults.colors(
            focusedContainerColor = Color.Transparent, unfocusedContainerColor = Color.Transparent,
            focusedIndicatorColor = Color.Transparent, unfocusedIndicatorColor = Color.Transparent, cursorColor = Blue,
        ),
    )
}

@Composable
fun AuthScreen(st: AppState) {
    val ctx = LocalContext.current
    var mode by remember { mutableStateOf("in") }
    var name by remember { mutableStateOf("") }
    var contact by remember { mutableStateOf("") }
    var pass by remember { mutableStateOf("") }
    var err by remember { mutableStateOf("") }
    Column(Modifier.fillMaxSize().statusBarsPadding().navigationBarsPadding().imePadding().verticalScroll(rememberScrollState()).padding(horizontal = 18.dp)) {
        Hero(112.dp, "Mafart store", "Войдите или создайте аккаунт")
        Row(Modifier.fillMaxWidth().padding(top = 6.dp).clip(RoundedCornerShape(12.dp)).background(Gray).padding(3.dp)) {
            listOf("in" to "Войти", "up" to "Регистрация").forEach { (m, l) ->
                Box(Modifier.weight(1f).clip(RoundedCornerShape(10.dp)).background(if (mode == m) Color.White else Color.Transparent)
                    .clickable { mode = m; err = "" }.padding(vertical = 10.dp), Alignment.Center) {
                    Text(l, fontWeight = FontWeight.Bold, color = if (mode == m) Blue else Mut)
                }
            }
        }
        Column(Modifier.fillMaxWidth().padding(top = 18.dp).clip(RoundedCornerShape(14.dp)).background(Color.White.copy(alpha = .9f))) {
            if (mode == "up") { Field(name, "Имя", { name = it }); HorizontalDivider(color = Line) }
            Field(contact, "Телефон или эл. почта", { contact = it }, KeyboardType.Email)
            HorizontalDivider(color = Line)
            Field(pass, "Пароль (от 6 символов)", { pass = it }, pw = true)
        }
        Text(err, color = Color(0xFFC0152F), fontSize = 14.sp, modifier = Modifier.padding(start = 4.dp, top = 8.dp).heightIn(min = 20.dp))
        WaveButton(if (mode == "in") "Войти" else "Зарегистрироваться", 20, 0.dp, 15.dp, Modifier.fillMaxWidth().padding(top = 10.dp)) {
            val k = normContact(contact)
            when {
                k == null -> err = "Введите номер телефона или адрес почты."
                pass.length < 6 -> err = "Пароль должен быть не короче 6 символов."
                mode == "up" && name.isBlank() -> err = "Введите имя."
                else -> {
                    val (a, e) = if (mode == "up") st.acc.register(name.trim(), k, pass) else st.acc.login(k, pass)
                    if (a == null) err = e ?: "" else {
                        err = ""; st.enter(a); (ctx as? MainActivity)?.reportAccount(a)
                        st.screen = if (mode == "up" || a.lang == null) Screen.LANG else Screen.STORE
                    }
                }
            }
        }
    }
}

@Composable
fun LangScreen(st: AppState) {
    Column(Modifier.fillMaxSize().statusBarsPadding().navigationBarsPadding().verticalScroll(rememberScrollState()).padding(horizontal = 18.dp)) {
        Hero(84.dp, "Язык · Language", null, 28)
        Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).background(Color.White.copy(alpha = .9f))) {
            LANGS.forEachIndexed { i, (code, label) ->
                Row(Modifier.fillMaxWidth().clickable {
                    st.lang = code; st.curKey?.let { st.acc.setLang(it, code) }; st.screen = Screen.STORE
                }.padding(16.dp), Arrangement.SpaceBetween) {
                    Text(label, fontSize = 18.sp, color = Ink)
                    if (st.lang == code) Text("✓", color = Blue, fontWeight = FontWeight.ExtraBold)
                }
                if (i < LANGS.lastIndex) HorizontalDivider(color = Line)
            }
        }
    }
}

@Composable
fun TopBar() {
    Column {
        Row(Modifier.fillMaxWidth().background(Color(0xD9F5F9FF)).statusBarsPadding().padding(horizontal = 18.dp, vertical = 10.dp), verticalAlignment = Alignment.CenterVertically) {
            Image(painterResource(R.drawable.ic_logo), null, Modifier.size(34.dp).clip(RoundedCornerShape(22)))
            Text("Mafart store", fontSize = 20.sp, fontWeight = FontWeight.Bold, color = Ink, modifier = Modifier.padding(start = 10.dp))
        }
        HorizontalDivider(color = Line)
    }
}

@Composable
fun Action(st: AppState, key: String, big: Boolean, onGo: (String) -> Unit) {
    val ctx = LocalContext.current
    val item = itemFor(key)
    val installedNow: Long? = remember(key, item.pkg, st.rev) { if (item.pkg.isEmpty()) null else installedCode(ctx, item.pkg) }
    val s = st.dl[key]
    when {
        s is Dl.Loading -> if (big) {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                WaveProgress(s.p, Modifier.weight(1f))
                Text("${s.p.toInt()}%", color = Blue, fontWeight = FontWeight.Black, textAlign = TextAlign.End, modifier = Modifier.padding(start = 8.dp).widthIn(min = 44.dp))
            }
        } else Ring(s.p)
        installedNow == null -> {   // не установлено — «Скачать»
            val painter = painterResource(btnRes(st.lang, item.btn))
            val ratio = painter.intrinsicSize.let { it.width / it.height }
            Image(painter, null, Modifier.height(if (big) 42.dp else 34.dp).aspectRatio(ratio).clickable { onGo(key) }, contentScale = ContentScale.FillBounds)
        }
        item.versionCode > (installedNow ?: 0L) -> {   // автор выложил новую версию — «Обновить» (ставится поверх, данные сохраняются)
            WaveButton(T[st.lang]!![12], if (big) 20 else 17, if (big) 34.dp else 22.dp, if (big) 9.dp else 6.dp) { onGo(key) }
        }
        else -> WaveButton(T[st.lang]!![4], if (big) 20 else 17, if (big) 34.dp else 26.dp, if (big) 9.dp else 6.dp) {
            ctx.packageManager.getLaunchIntentForPackage(item.pkg)?.let { ctx.startActivity(it) } ?: run { st.toast = item.name }
        }
    }
}

@Composable
fun Slot(st: AppState, key: String, onGo: (String) -> Unit) {
    val item = itemFor(key)
    val shape = RoundedCornerShape(20.dp)
    Column(
        Modifier.width(150.dp).height(190.dp).shadow(6.dp, shape).clip(shape).background(Color.White.copy(alpha = .92f))
            .clickable { st.detail = key }.padding(14.dp),
        Arrangement.spacedBy(6.dp),
    ) {
        AppIcon(item, 64.dp)
        if (!item.empty) {
            Text(item.name, fontWeight = FontWeight.SemiBold, fontSize = 16.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
            Text(if (item.price != null) "${item.sub} · ${item.price}" else item.sub, color = Mut, fontSize = 13.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
        Spacer(Modifier.weight(1f))
        Box(Modifier.fillMaxWidth(), Alignment.CenterStart) { Action(st, key, false, onGo) }
    }
}

@Composable
fun Shelves(st: AppState, ids: List<Int>, onGo: (String) -> Unit) {
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(vertical = 14.dp)) {
        repeat(ROWS) { r ->
            Row(Modifier.horizontalScroll(rememberScrollState()).padding(start = 18.dp, end = 18.dp, bottom = 14.dp), Arrangement.spacedBy(12.dp)) {
                repeat(PER) { k ->
                    val n = r * PER + k
                    Slot(st, ids.getOrNull(n)?.toString() ?: "e$n", onGo)
                }
            }
        }
    }
}

@Composable
fun SearchTab(st: AppState, onGo: (String) -> Unit) {
    var q by remember { mutableStateOf("") }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(18.dp)) {
        TextField(q, { q = it }, Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)), singleLine = true,
            placeholder = { Text(T[st.lang]!![7], color = Mut) },
            colors = TextFieldDefaults.colors(focusedContainerColor = Gray, unfocusedContainerColor = Gray,
                focusedIndicatorColor = Color.Transparent, unfocusedIndicatorColor = Color.Transparent, cursorColor = Blue))
        Spacer(Modifier.height(12.dp))
        APPS.forEachIndexed { i, a ->
            if (a.name.contains(q, ignoreCase = true)) { Slot(st, i.toString(), onGo); Spacer(Modifier.height(12.dp)) }
        }
    }
}

@Composable
fun ProfileTab(st: AppState) {
    val p = PF[st.lang]!!
    val langName = LANGS.first { it.first == st.lang }.second
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(18.dp), horizontalAlignment = Alignment.CenterHorizontally) {
        Image(painterResource(R.drawable.ic_logo), null, Modifier.padding(top = 10.dp).size(96.dp).clip(CircleShape))
        Text(st.user, fontSize = 24.sp, fontWeight = FontWeight.Bold, modifier = Modifier.padding(top = 14.dp))
        Text(st.contact, color = Mut, modifier = Modifier.padding(bottom = 18.dp))
        Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).background(Color.White.copy(alpha = .9f))) {
            Row(Modifier.fillMaxWidth().clickable { st.screen = Screen.LANG }.padding(16.dp), Arrangement.SpaceBetween) {
                Text(p[1], fontSize = 17.sp); Text(langName, color = Mut)
            }
            HorizontalDivider(color = Line)
            Row(Modifier.fillMaxWidth().clickable { st.signOut() }.padding(16.dp)) { Text(p[2], fontSize = 17.sp) }
        }
    }
}

@Composable
fun TabBar(st: AppState) {
    val t = T[st.lang]!!
    val labels = listOf(t[0], t[1], t[2], t[3], PF[st.lang]!![0])
    Column(Modifier.background(Color.White.copy(alpha = .9f))) {
        HorizontalDivider(color = Line)
        Row(Modifier.fillMaxWidth().navigationBarsPadding().padding(vertical = 8.dp)) {
            Tab.entries.forEachIndexed { i, tab ->
                val c = if (st.tab == tab) Blue else Color(0xFF8A94AD)
                Column(Modifier.weight(1f).clickable { st.tab = tab }, horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(3.dp)) {
                    TabIcon(tab, c)
                    Text(labels[i], color = c, fontSize = 11.sp, fontWeight = FontWeight.SemiBold, maxLines = 1)
                }
            }
        }
    }
}

@Composable
fun StoreScreen(st: AppState, onGo: (String) -> Unit) {
    Box(Modifier.fillMaxSize()) {
        Column(Modifier.fillMaxSize()) {
            TopBar()
            Box(Modifier.weight(1f)) {
                when (st.tab) {
                    Tab.TODAY -> Shelves(st, APPS.indices.toList(), onGo)
                    Tab.GAMES -> Shelves(st, APPS.indices.filter { APPS[it].kind == Kind.GAME }, onGo)
                    Tab.APPS -> Shelves(st, APPS.indices.filter { APPS[it].kind == Kind.APP }, onGo)
                    Tab.SEARCH -> SearchTab(st, onGo)
                    Tab.PROFILE -> ProfileTab(st)
                }
            }
            TabBar(st)
        }
        DetailSheet(st, onGo)
    }
}

@Composable
fun DetailSheet(st: AppState, onGo: (String) -> Unit) {
    val holder = remember { arrayOf("e0") }
    st.detail?.let { holder[0] = it }
    BackHandler(enabled = st.detail != null) { st.detail = null }
    AnimatedVisibility(st.detail != null, enter = slideInVertically { it }, exit = slideOutVertically { it }) {
        val key = holder[0]
        val item = itemFor(key)
        val t = T[st.lang]!!
        Box(Modifier.fillMaxSize().background(Color(0xFFF3F7FF))) {
            Column(Modifier.fillMaxSize().statusBarsPadding().verticalScroll(rememberScrollState())) {
                Row(Modifier.padding(start = 20.dp, end = 20.dp, top = 56.dp), Arrangement.spacedBy(16.dp), Alignment.Top) {
                    AppIcon(item, 118.dp)
                    Column(Modifier.weight(1f)) {
                        Text(item.name, fontSize = 24.sp, fontWeight = FontWeight.Bold)
                        Text(if (item.price != null) "${item.sub} · ${item.price}" else item.sub, color = Mut, fontSize = 13.sp)
                        Spacer(Modifier.height(14.dp))
                        Action(st, key, true, onGo)
                    }
                }
                Column(Modifier.padding(horizontal = 20.dp, vertical = 22.dp)) {
                    HorizontalDivider(color = Line)
                    Row(Modifier.fillMaxWidth().height(IntrinsicSize.Min).padding(vertical = 12.dp)) {
                        val vals = listOf(
                            t[9] to (item.rating?.let { "%.1f ★".format(it) } ?: ""),
                            t[10] to (item.age ?: ""),
                            t[11] to if (item.empty) "" else "#${(key.toIntOrNull() ?: 0) + 1}",
                        )
                        vals.forEachIndexed { i, (label, v) ->
                            Column(Modifier.weight(1f), horizontalAlignment = Alignment.CenterHorizontally) {
                                Text(label, color = Mut, fontSize = 12.sp)
                                Text(v.ifEmpty { "\u00A0" }, fontSize = 19.sp, fontWeight = FontWeight.Bold)
                            }
                            if (i < vals.lastIndex) VerticalDivider(color = Line)
                        }
                    }
                    HorizontalDivider(color = Line)
                }
                val text = item.desc[st.lang] ?: item.desc["en"] ?: ""
                if (text.isNotEmpty()) Text(text, color = Ink, fontSize = 15.sp, lineHeight = 21.sp, modifier = Modifier.padding(start = 20.dp, end = 20.dp, bottom = 22.dp))
                else Box(Modifier.padding(start = 20.dp, end = 20.dp, bottom = 22.dp).fillMaxWidth().height(90.dp)
                    .clip(RoundedCornerShape(16.dp)).background(Color.White.copy(alpha = .55f)).dashed(16.dp))
                if (item.whatsNew.isNotEmpty()) Text((if (st.lang == "ru") "Что нового в ${item.versionName}: " else "What's new in ${item.versionName}: ") + item.whatsNew,
                    color = Ink, fontSize = 14.sp, lineHeight = 20.sp, modifier = Modifier.padding(start = 20.dp, end = 20.dp, bottom = 22.dp))
                Row(Modifier.horizontalScroll(rememberScrollState()).padding(start = 20.dp, end = 20.dp, bottom = 40.dp), Arrangement.spacedBy(12.dp)) {
                    if (item.screenshots.isNotEmpty()) item.screenshots.forEach {
                        AsyncImage(it, null, Modifier.height(380.dp).clip(RoundedCornerShape(26.dp)))
                    } else repeat(3) {
                        Box(Modifier.size(190.dp, 380.dp).clip(RoundedCornerShape(26.dp)).background(Color.White.copy(alpha = .55f)).dashed(26.dp))
                    }
                }
            }
            Box(Modifier.align(Alignment.TopEnd).statusBarsPadding().padding(14.dp).size(34.dp).clip(CircleShape).background(Gray)
                .clickable { st.detail = null }, Alignment.Center) { Text("✕", fontSize = 18.sp, color = Ink) }
        }
    }
}
