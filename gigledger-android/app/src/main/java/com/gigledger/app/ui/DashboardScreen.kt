package com.gigledger.app.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.FilterChip
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.gigledger.app.AppData
import com.gigledger.core.Analytics
import com.gigledger.core.DateRange
import java.time.LocalDate
import java.time.format.TextStyle
import java.util.Locale

@Composable
fun DashboardScreen(data: AppData, modifier: Modifier = Modifier) {
    val a = Analytics(data.settings)
    val today = LocalDate.now()
    var period by rememberSaveable { mutableIntStateOf(0) }
    val range = when (period) {
        0 -> DateRange.week(today, data.settings.weekStartsOn)
        1 -> DateRange.month(today)
        else -> DateRange.year(today)
    }
    val s = a.summarize(range, data.shifts, data.expenses)
    val goal = a.weeklyGoal(today, data.shifts, data.expenses)

    Column(modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp)) {
        Text("GigLedger", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
        Row(Modifier.padding(vertical = 8.dp)) {
            listOf("Week", "Month", "Year").forEachIndexed { i, l ->
                FilterChip(selected = period == i, onClick = { period = i }, label = { Text(l) }, modifier = Modifier.padding(end = 8.dp))
            }
        }

        HighlightCard {
            Text("Weekly goal", style = MaterialTheme.typography.labelLarge)
            Text("${money(goal.earnedCents)} of ${money(goal.goalCents)}", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
            LinearProgressIndicator(progress = { goal.fraction.toFloat() }, modifier = Modifier.fillMaxWidth().padding(vertical = 8.dp))
            Text(
                if (goal.remainingCents == 0L) "Goal reached. Nice week."
                else "${money(goal.remainingCents)} to go: about ${money(goal.neededPerDayCents)} profit a day for ${goal.daysLeft} day(s).",
                style = MaterialTheme.typography.bodyMedium,
            )
        }

        SectionTitle("What you really make per hour")
        StatRow(
            Triple("Active $/hr", money(s.activeHourlyCents), "on deliveries only"),
            Triple("Actual $/hr", money(s.actualHourlyCents), "all time online"),
            Triple("True $/hr", money(s.trueHourlyCents), "after car costs"),
        )
        if (s.activeShare != null) {
            Text(
                "You were on a delivery ${pct(s.activeShare)} of the time you were online. " +
                    "The other ${pct(1 - s.activeShare!!)} was unpaid waiting.",
                style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(bottom = 8.dp),
            )
        }

        SectionTitle("Totals")
        StatRow(
            Triple("Gross", money(s.grossCents), "tips ${money(s.tipsCents)}"),
            Triple("Profit", money(s.profitCents), "${s.shiftCount} shifts"),
        )
        StatRow(
            Triple("Fuel (est.)", money(s.estFuelCents), null),
            Triple("Depreciation", money(s.estDepreciationCents), null),
            Triple("Other costs", money(s.otherExpenseCents), null),
        )
        StatRow(
            Triple("$/mile", money(s.grossPerMileCents), String.format(Locale.US, "%.0f mi", s.miles)),
            Triple("Online", hours(s.elapsedMinutes), "active ${hours(s.activeMinutes)}"),
            Triple("Orders", s.deliveries.toString(), null),
        )

        if (period == 0) {
            SectionTitle("Daily profit")
            val days = a.daily(range, data.shifts)
            BarChart(
                values = days.map { it.profitCents / 100.0 },
                labels = days.map { it.date.dayOfWeek.getDisplayName(TextStyle.SHORT, Locale.getDefault()) },
            )
            days.filter { it.minutes > 0 }.forEach { d ->
                Text("${d.date}: ${money(d.profitCents)} profit on ${money(d.grossCents)} gross, ${hours(d.minutes)}",
                    style = MaterialTheme.typography.bodySmall)
            }
        }
        if (data.shifts.isEmpty()) {
            Text("No shifts yet. Open Log and scan a screenshot of your earnings to get started.",
                modifier = Modifier.padding(top = 16.dp), style = MaterialTheme.typography.bodyLarge)
        }
    }
}
