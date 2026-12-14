package com.gigledger.app.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.gigledger.app.AppData
import com.gigledger.core.Analytics
import com.gigledger.core.DateRange
import com.gigledger.core.DeductionMethod
import java.time.LocalDate
import java.time.format.DateTimeFormatter

@Composable
fun TaxScreen(data: AppData, modifier: Modifier = Modifier) {
    val a = Analytics(data.settings)
    val today = LocalDate.now()
    val year = DateRange.year(today)
    val t = a.taxes(data.shifts.filter { it.date in year }, data.expenses.filter { it.date in year })
    val next = Analytics.quarterlyDueDates(today.year).plus(Analytics.quarterlyDueDates(today.year - 1))
        .filter { !it.isBefore(today) }.minOrNull()
    val fmt = DateTimeFormatter.ofPattern("MMM d, yyyy")

    Column(modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp)) {
        Text("Taxes ${today.year}", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
        HighlightCard {
            Text("Set aside so far", style = MaterialTheme.typography.labelLarge)
            Text(money(t.totalCents), style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
            Text("About ${pct(t.setAsideRate)} of every dollar you gross.")
            if (next != null) Text("Next estimated payment due ${next.format(fmt)}.")
        }
        StatRow(
            Triple("Gross", money(t.grossCents), null),
            Triple("Deductions", money(t.deductionsCents),
                if (data.settings.deductionMethod == DeductionMethod.STANDARD_MILEAGE) "mileage + other" else "actual costs"),
        )
        StatRow(
            Triple("Net profit", money(t.netProfitCents), null),
            Triple("SE tax", money(t.selfEmploymentTaxCents), "15.3%"),
            Triple("Income tax", money(t.incomeTaxCents), pct(data.settings.incomeTaxRate)),
        )
        SectionTitle("How this is worked out")
        Text(
            "Self-employment tax is 15.3% of 92.35% of net profit. Income tax uses the rate you set in Settings, " +
                "applied after deducting half the SE tax. With the standard mileage method, fuel, repairs, insurance " +
                "and car payments are covered by the per-mile rate and aren't deducted separately; tolls, parking, " +
                "phone and supplies still are.\n\nThis is a planning estimate, not tax advice. It ignores the standard " +
                "deduction, other income, credits and the Social Security wage cap.",
            style = MaterialTheme.typography.bodySmall,
        )
    }
}
