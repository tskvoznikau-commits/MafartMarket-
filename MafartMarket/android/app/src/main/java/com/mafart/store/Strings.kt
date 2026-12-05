package com.mafart.store

val LANGS = listOf(
    "ru" to "Русский", "en" to "English", "fr" to "Français", "es" to "Español", "de" to "Deutsch",
    "it" to "Italiano", "zh" to "中文", "ja" to "日本語", "ko" to "한국어",
)

/** 0 Сегодня, 1 Игры, 2 Приложения, 3 Поиск, 4 Открыть, 5 Язык, 6 Приложение дня, 7 Поиск (подсказка),
 *  8 Выбор редакции, 9 Оценки, 10 Возраст, 11 В чарте, 12 Обновить */
val T: Map<String, List<String>> = mapOf(
    "ru" to listOf("Сегодня", "Игры", "Приложения", "Поиск", "Открыть", "Язык", "Приложение дня", "Игры, приложения и другое", "Выбор редакции", "Оценки", "Возраст", "В чарте", "Обновить"),
    "en" to listOf("Today", "Games", "Apps", "Search", "Open", "Language", "App of the Day", "Games, apps and more", "Editors’ Choice", "Ratings", "Age", "Chart", "Update"),
    "fr" to listOf("Aujourd’hui", "Jeux", "Apps", "Rechercher", "Ouvrir", "Langue", "App du jour", "Jeux, apps et plus", "Choix de la rédaction", "Avis", "Âge", "Classement", "Mettre à jour"),
    "es" to listOf("Hoy", "Juegos", "Apps", "Buscar", "Abrir", "Idioma", "App del día", "Juegos, apps y más", "Selección de editores", "Valoraciones", "Edad", "Ranking", "Actualizar"),
    "de" to listOf("Heute", "Spiele", "Apps", "Suchen", "Öffnen", "Sprache", "App des Tages", "Spiele, Apps und mehr", "Auswahl der Redaktion", "Bewertungen", "Alter", "Charts", "Aktualisieren"),
    "it" to listOf("Oggi", "Giochi", "App", "Cerca", "Apri", "Lingua", "App del giorno", "Giochi, app e altro", "Scelta della redazione", "Valutazioni", "Età", "Classifica", "Aggiorna"),
    "zh" to listOf("今天", "游戏", "应用", "搜索", "打开", "语言", "每日应用", "游戏、应用等", "编辑精选", "评分", "年龄", "排行榜", "更新"),
    "ja" to listOf("今日", "ゲーム", "アプリ", "検索", "開く", "言語", "今日のApp", "ゲーム、アプリなど", "編集部のおすすめ", "評価", "年齢", "チャート", "アップデート"),
    "ko" to listOf("투데이", "게임", "앱", "검색", "열기", "언어", "오늘의 앱", "게임, 앱 등", "에디터 추천", "평가", "연령", "차트", "업데이트"),
)

/** Профиль, Язык, Выйти */
val PF: Map<String, List<String>> = mapOf(
    "ru" to listOf("Профиль", "Язык", "Выйти"),
    "en" to listOf("Profile", "Language", "Sign out"),
    "fr" to listOf("Profil", "Langue", "Se déconnecter"),
    "es" to listOf("Perfil", "Idioma", "Cerrar sesión"),
    "de" to listOf("Profil", "Sprache", "Abmelden"),
    "it" to listOf("Profilo", "Lingua", "Esci"),
    "zh" to listOf("个人资料", "语言", "退出登录"),
    "ja" to listOf("プロフィール", "言語", "ログアウト"),
    "ko" to listOf("프로필", "언어", "로그아웃"),
)
