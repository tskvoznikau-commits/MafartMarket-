package com.mafart.store

import androidx.compose.animation.core.*
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import coil.compose.AsyncImage
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.draw.scale
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.*
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.clipRect
import androidx.compose.ui.graphics.drawscope.withTransform
import androidx.compose.ui.graphics.vector.PathParser
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlin.math.PI
import kotlin.math.sin

val Blue = Color(0xFF0028FF)
val Ink = Color(0xFF0B1533)
val Mut = Color(0xFF7A85A3)
val Line = Color(0x1F0B1533)
val Gray = Color(0x33788298)

fun Modifier.dashed(radius: Dp, color: Color = Color(0x380028FF), width: Dp = 2.dp): Modifier = drawBehind {
    drawRoundRect(
        color, cornerRadius = CornerRadius(radius.toPx()),
        style = Stroke(width.toPx(), pathEffect = PathEffect.dashPathEffect(floatArrayOf(10f, 8f))),
    )
}

@Composable
fun AppIcon(item: AppItem, size: Dp) {
    val shape = RoundedCornerShape(percent = 22)
    when {
        item.empty -> Box(Modifier.size(size).clip(shape).background(Color.White.copy(alpha = .55f)).dashed(size * 0.224f))
        item.iconUrl.isNotEmpty() -> AsyncImage(item.iconUrl, null, Modifier.size(size).clip(shape))
        item.logo -> Image(painterResource(R.drawable.ic_logo), null, Modifier.size(size).clip(shape))
        else -> Box(Modifier.size(size).clip(shape).background(Color(item.color)), Alignment.Center) {
            Text(item.emoji, fontSize = (size.value * .5f).sp)
        }
    }
}

/** Текст с чёрной обводкой и белой заливкой — как на ваших кнопках. */
@Composable
fun OutlinedText(text: String, size: Int) {
    Box {
        Text(text, fontSize = size.sp, fontWeight = FontWeight.Black,
            style = TextStyle(color = Color.Black, drawStyle = Stroke(width = size * 0.35f, join = StrokeJoin.Round)))
        Text(text, fontSize = size.sp, fontWeight = FontWeight.Black, color = Color.White)
    }
}

/** Синяя «таблетка» с белой волной (кнопки «Открыть», «Войти», «Зарегистрироваться»). */
@Composable
fun WaveButton(text: String, fontSize: Int, hPad: Dp, vPad: Dp, modifier: Modifier = Modifier, onClick: () -> Unit) {
    Box(
        modifier.clip(CircleShape).background(Blue).drawBehind {
            val sx = size.width / 200f
            val sy = size.height / 60f
            val p = Path().apply {
                moveTo(-5 * sx, 40 * sy)
                cubicTo(40 * sx, 10 * sy, 70 * sx, 70 * sy, 120 * sx, 40 * sy)
                cubicTo(170 * sx, 10 * sy, 190 * sx, 20 * sy, 210 * sx, 10 * sy)
            }
            drawPath(p, Color.White, style = Stroke(9 * sy))
        }.clickable(onClick = onClick).padding(horizontal = hPad, vertical = vPad),
        contentAlignment = Alignment.Center,
    ) { OutlinedText(text, fontSize) }
}

/** Кольцо загрузки (как в App Store) — в карточках. */
@Composable
fun Ring(p: Float) {
    val t = rememberInfiniteTransition(label = "ring")
    val sc by t.animateFloat(1f, 1.08f, infiniteRepeatable(tween(500), RepeatMode.Reverse), label = "s")
    Box(Modifier.size(34.dp).scale(sc), Alignment.Center) {
        Canvas(Modifier.fillMaxSize()) {
            val sw = 3.3.dp.toPx()
            val tl = Offset(sw / 2, sw / 2)
            val sz = Size(size.width - sw, size.height - sw)
            drawArc(Color(0xFFD3DCFF), 0f, 360f, false, tl, sz, style = Stroke(sw))
            drawArc(Blue, -90f, 360f * p / 100f, false, tl, sz, style = Stroke(sw, cap = StrokeCap.Round))
        }
        Box(Modifier.size(12.dp).clip(RoundedCornerShape(3.dp)).background(Blue))
    }
}

/** Полоса загрузки с бегущими полосками и волной — на странице приложения. */
@Composable
fun WaveProgress(p: Float, modifier: Modifier = Modifier) {
    val t = rememberInfiniteTransition(label = "wp")
    val off by t.animateFloat(0f, 1f, infiniteRepeatable(tween(700, easing = LinearEasing)), label = "o")
    val ph by t.animateFloat(0f, 1f, infiniteRepeatable(tween(1400, easing = LinearEasing)), label = "p")
    Box(
        modifier.height(30.dp).clip(CircleShape).background(Color.White).drawBehind {
            val w = size.width
            val h = size.height
            val period = 28.dp.toPx()
            clipRect(0f, 0f, w * p / 100f, h) {
                drawRect(Blue)
                var x = -period * 2 + off * period
                while (x < w + period) {
                    val path = Path().apply {
                        moveTo(x, h); lineTo(x + period / 2, h)
                        lineTo(x + period / 2 + h * .5f, 0f); lineTo(x + h * .5f, 0f); close()
                    }
                    drawPath(path, Color(0xFF3D6BFF))
                    x += period
                }
            }
            val wave = Path().apply {
                moveTo(0f, h)
                var x = 0f
                while (x <= w) {
                    lineTo(x, h - 5.dp.toPx() + sin((x / (w / 2f) + ph) * 2 * PI).toFloat() * 3.dp.toPx())
                    x += 4f
                }
                lineTo(w, h); close()
            }
            drawPath(wave, Color.White.copy(alpha = .8f))
        }.border(3.dp, Blue, CircleShape),
    )
}

@Composable
fun TabIcon(tab: Tab, color: Color) {
    Canvas(Modifier.size(26.dp)) {
        val s = size.width / 26f
        fun path(d: String) = PathParser().parsePathString(d).toPath()
        withTransform({ scale(s, s, pivot = Offset.Zero) }) {
            val st = Stroke(1.8f, cap = StrokeCap.Round, join = StrokeJoin.Round)
            when (tab) {
                Tab.TODAY -> {
                    drawRoundRect(color, Offset(4f, 4f), Size(18f, 18f), CornerRadius(4f), style = st)
                    drawPath(path("M9 10h8M9 14h8M9 18h4"), color, style = st)
                }
                Tab.GAMES -> {
                    drawRoundRect(color, Offset(3f, 8f), Size(20f, 11f), CornerRadius(5.5f), style = st)
                    drawPath(path("M8 11v5M5.5 13.5h5"), color, style = st)
                    drawCircle(color, 0.8f, Offset(17f, 12.5f)); drawCircle(color, 0.8f, Offset(19f, 15f))
                }
                Tab.APPS -> drawPath(path("M13 4l9 5-9 5-9-5z M4 13l9 5 9-5 M4 17l9 5 9-5"), color, style = st)
                Tab.SEARCH -> {
                    drawCircle(color, 7f, Offset(11f, 11f), style = st)
                    drawLine(color, Offset(16.5f, 16.5f), Offset(22f, 22f), 1.8f, StrokeCap.Round)
                }
                Tab.PROFILE -> {
                    drawCircle(color, 4.5f, Offset(13f, 9f), style = st)
                    drawPath(path("M4 22c1-5 5-7 9-7s8 2 9 7"), color, style = st)
                }
            }
        }
    }
}
