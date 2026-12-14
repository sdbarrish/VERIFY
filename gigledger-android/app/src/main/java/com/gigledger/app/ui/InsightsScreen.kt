package com.gigledger.app.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.gigledger.app.AppData
import com.gigledger.core.Analytics
import com.gigledger.core.GroupStat
import java.time.DayOfWeek
import java.time.format.TextStyle
import java.util.Locale

@Composable
fun InsightsScreen(data: AppData, modifier: Modifier = Modifier) {
    val a = Analytics(data.settings)
    val shifts = data.shifts
    Column(modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp)) {
        Text("Insights", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
        Text("Ranked by true $/hr: profit after fuel and depreciation, per hour online.",
            style = MaterialTheme.typography.bodySmall)
        if (shifts.isEmpty()) {
            Text("Log a few shifts to see your best hours, areas and apps.", Modifier.padding(top = 16.dp))
            return@Column
        }

        SectionTitle("Best hours to work")
        val buckets = a.byHourOfDay(shifts)
        // Ignore hours with under an hour of total data: too little to judge.
        val ranked = buckets.filter { it.minutesWorked >= 60 }.sortedByDescending { it.hourlyCents ?: Long.MIN_VALUE }
        val top = ranked.take(3).map { it.hour }.toSet()
        BarChart(
            values = buckets.map { (it.hourlyCents ?: 0) / 100.0 },
            labels = (0 until 24).map { if (it % 3 == 0) hourLabel(it) else "" },
            highlight = top,
        )
        ranked.take(3).forEach {
            Text("${hourLabel(it.hour)}–${hourLabel((it.hour + 1) % 24)}: ${money(it.hourlyCents)}/hr " +
                "(${hours(it.minutesWorked.toLong())} logged)", style = MaterialTheme.typography.bodyMedium)
        }
        ranked.lastOrNull()?.takeIf { ranked.size > 3 }?.let {
            Text("Slowest: ${hourLabel(it.hour)} at ${money(it.hourlyCents)}/hr", style = MaterialTheme.typography.bodySmall)
        }

        SectionTitle("Areas")
        GroupTable(a.byZone(shifts))

        SectionTitle("Apps")
        GroupTable(a.byPlatform(shifts))

        SectionTitle("Days of the week")
        GroupTable(a.byDayOfWeek(shifts).map {
            it.copy(key = DayOfWeek.valueOf(it.key).getDisplayName(TextStyle.FULL, Locale.getDefault()))
        })
    }
}

private fun hourLabel(h: Int) = when {
    h == 0 -> "12a"; h < 12 -> "${h}a"; h == 12 -> "12p"; else -> "${h - 12}p"
}

@Composable
private fun GroupTable(rows: List<GroupStat>) {
    Row(Modifier.fillMaxWidth().padding(bottom = 4.dp)) {
        listOf("" to 2f, "True $/hr" to 1.2f, "Active $/hr" to 1.2f, "$/mi" to 1f, "Hours" to 1f).forEach { (h, w) ->
            Text(h, Modifier.weight(w), style = MaterialTheme.typography.labelSmall)
        }
    }
    HorizontalDivider()
    rows.forEach { r ->
        val s = r.summary
        Row(Modifier.fillMaxWidth().padding(vertical = 6.dp)) {
            Text(r.key, Modifier.weight(2f), fontWeight = FontWeight.Medium, maxLines = 1)
            Text(money(s.trueHourlyCents), Modifier.weight(1.2f))
            Text(money(s.activeHourlyCents), Modifier.weight(1.2f))
            Text(money(s.grossPerMileCents), Modifier.weight(1f))
            Text(String.format(Locale.US, "%.1f", s.elapsedMinutes / 60.0), Modifier.weight(1f))
        }
    }
}
