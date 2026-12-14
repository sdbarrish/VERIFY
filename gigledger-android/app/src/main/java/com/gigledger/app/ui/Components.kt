package com.gigledger.app.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import com.gigledger.core.Money
import java.util.Locale

private val Teal = Color(0xFF0F766E)

@Composable
fun GigTheme(content: @Composable () -> Unit) {
    val scheme = if (isSystemInDarkTheme())
        darkColorScheme(primary = Color(0xFF5EEAD4), secondary = Color(0xFFFBBF24))
    else lightColorScheme(primary = Teal, secondary = Color(0xFFB45309))
    MaterialTheme(colorScheme = scheme, content = content)
}

fun money(c: Long?) = Money.format(c)
fun hours(minutes: Long) = String.format(Locale.US, "%.1f h", minutes / 60.0)
fun pct(f: Double?) = f?.let { String.format(Locale.US, "%.0f%%", it * 100) } ?: "—"

@Composable
fun SectionTitle(text: String) {
    Text(text, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold,
        modifier = Modifier.padding(top = 16.dp, bottom = 8.dp))
}

@Composable
fun StatCard(label: String, value: String, modifier: Modifier = Modifier, sub: String? = null) {
    Card(modifier) {
        Column(Modifier.padding(12.dp)) {
            Text(label, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Text(value, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.SemiBold)
            if (sub != null) Text(sub, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
fun StatRow(vararg items: Triple<String, String, String?>) {
    Row(Modifier.fillMaxWidth().padding(bottom = 8.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        items.forEach { (l, v, s) -> StatCard(l, v, Modifier.weight(1f), s) }
    }
}

@Composable
fun HighlightCard(content: @Composable () -> Unit) {
    Card(
        Modifier.fillMaxWidth().padding(bottom = 8.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer),
    ) { Column(Modifier.padding(16.dp)) { content() } }
}

/** Simple vertical bars; negative values draw below the baseline in the error colour. */
@Composable
fun BarChart(values: List<Double>, labels: List<String>, modifier: Modifier = Modifier, highlight: Set<Int> = emptySet()) {
    val pos = MaterialTheme.colorScheme.primary
    val hi = MaterialTheme.colorScheme.secondary
    val neg = MaterialTheme.colorScheme.error
    val muted = MaterialTheme.colorScheme.surfaceVariant
    val max = values.maxOfOrNull { kotlin.math.abs(it) }?.takeIf { it > 0 } ?: 1.0
    val hasNeg = values.any { it < 0 }
    Column(modifier) {
        Canvas(Modifier.fillMaxWidth().height(120.dp)) {
            val n = values.size.coerceAtLeast(1)
            val slot = size.width / n
            val barW = slot * 0.7f
            val base = if (hasNeg) size.height * 0.75f else size.height
            val span = if (hasNeg) size.height * 0.75f else size.height
            drawRect(muted, Offset(0f, base - 1f), Size(size.width, 2f))
            values.forEachIndexed { i, v ->
                val h = (kotlin.math.abs(v) / max * span).toFloat()
                val x = i * slot + (slot - barW) / 2
                val color = when { v < 0 -> neg; i in highlight -> hi; else -> pos }
                val top = if (v >= 0) base - h else base
                drawRoundRect(color, Offset(x, top), Size(barW, h.coerceAtLeast(1f)), CornerRadius(3f, 3f))
            }
        }
        Spacer(Modifier.height(4.dp))
        Row(Modifier.fillMaxWidth()) {
            labels.forEach { Text(it, Modifier.weight(1f), style = MaterialTheme.typography.labelSmall, maxLines = 1) }
        }
    }
}

@Composable
fun Field(label: String, value: String, onChange: (String) -> Unit, modifier: Modifier = Modifier,
          number: Boolean = false, placeholder: String? = null) {
    OutlinedTextField(
        value = value, onValueChange = onChange, label = { Text(label) }, singleLine = true,
        placeholder = placeholder?.let { { Text(it) } },
        keyboardOptions = if (number) KeyboardOptions(keyboardType = KeyboardType.Decimal) else KeyboardOptions.Default,
        modifier = modifier.fillMaxWidth().padding(bottom = 6.dp),
    )
}
