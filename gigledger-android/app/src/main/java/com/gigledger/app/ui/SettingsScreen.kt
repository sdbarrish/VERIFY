package com.gigledger.app.ui

import android.content.Context
import android.content.Intent
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.core.content.FileProvider
import com.gigledger.app.AppData
import com.gigledger.app.AppViewModel
import com.gigledger.core.Analytics
import com.gigledger.core.DeductionMethod
import com.gigledger.core.Money
import java.io.File
import java.util.Locale

@Composable
fun SettingsScreen(data: AppData, apiKey: String, vm: AppViewModel, modifier: Modifier = Modifier) {
    val s = data.settings
    val ctx = LocalContext.current
    var mpg by remember(s) { mutableStateOf(s.mpg.toString()) }
    var gas by remember(s) { mutableStateOf(String.format(Locale.US, "%.2f", s.gasPriceCentsPerGallon / 100.0)) }
    var dep by remember(s) { mutableStateOf(String.format(Locale.US, "%.2f", s.depreciationCentsPerMile / 100.0)) }
    var irs by remember(s) { mutableStateOf(String.format(Locale.US, "%.3f", s.irsMileageRateCents / 100.0)) }
    var tax by remember(s) { mutableStateOf(String.format(Locale.US, "%.0f", s.incomeTaxRate * 100)) }
    var goal by remember(s) { mutableStateOf(String.format(Locale.US, "%.0f", s.weeklyGoalCents / 100.0)) }
    var method by remember(s) { mutableStateOf(s.deductionMethod) }
    var key by remember(apiKey) { mutableStateOf(apiKey) }
    var saved by remember { mutableStateOf(false) }

    Column(modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp)) {
        Text("Settings", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)

        SectionTitle("Goal")
        Field("Weekly profit goal $", goal, { goal = it }, number = true)

        SectionTitle("Your vehicle")
        Field("Fuel economy (MPG)", mpg, { mpg = it }, number = true)
        Field("Gas price $/gallon", gas, { gas = it }, number = true)
        Field("Depreciation & wear $/mile", dep, { dep = it }, number = true)
        Text("Rough guide: what you paid, minus what it'll sell for, divided by the miles you'll drive it. " +
            "Add tyres and routine maintenance. 10–25¢ a mile is typical.", style = MaterialTheme.typography.bodySmall)

        SectionTitle("Taxes")
        Row {
            FilterChip(method == DeductionMethod.STANDARD_MILEAGE, { method = DeductionMethod.STANDARD_MILEAGE },
                { Text("Standard mileage") }, Modifier.padding(end = 8.dp))
            FilterChip(method == DeductionMethod.ACTUAL_EXPENSES, { method = DeductionMethod.ACTUAL_EXPENSES },
                { Text("Actual expenses") })
        }
        Field("IRS mileage rate $/mile", irs, { irs = it }, number = true)
        Field("Income tax rate % (federal + state)", tax, { tax = it }, number = true)

        Button(onClick = {
            vm.updateSettings(s.copy(
                mpg = mpg.toDoubleOrNull()?.takeIf { it > 0 } ?: s.mpg,
                gasPriceCentsPerGallon = Money.parse(gas) ?: s.gasPriceCentsPerGallon,
                depreciationCentsPerMile = Money.parse(dep) ?: s.depreciationCentsPerMile,
                irsMileageRateCents = irs.toDoubleOrNull()?.times(100) ?: s.irsMileageRateCents,
                incomeTaxRate = tax.toDoubleOrNull()?.div(100)?.coerceIn(0.0, 0.6) ?: s.incomeTaxRate,
                weeklyGoalCents = Money.parse(goal) ?: s.weeklyGoalCents,
                deductionMethod = method,
            ))
            saved = true
        }, Modifier.padding(top = 8.dp)) { Text("Save settings") }
        if (saved) Text("Saved.", style = MaterialTheme.typography.bodySmall)

        SectionTitle("Screenshot reading")
        OutlinedTextField(
            value = key, onValueChange = { key = it }, singleLine = true, label = { Text("Anthropic API key") },
            visualTransformation = PasswordVisualTransformation(),
        )
        Text("Screenshots are sent to Anthropic's API to read them. The key is stored only on this phone. " +
            "Get one at console.anthropic.com.", style = MaterialTheme.typography.bodySmall)
        OutlinedButton(onClick = { vm.setApiKey(key) }, Modifier.padding(top = 4.dp)) { Text("Save key") }

        SectionTitle("Your data")
        OutlinedButton(onClick = { shareCsv(ctx, data) }) { Text("Export shifts & expenses (CSV)") }
    }
}

private fun csv(v: Any?) = "\"" + v.toString().replace("\"", "\"\"") + "\""

private fun shareCsv(ctx: Context, data: AppData) {
    val a = Analytics(data.settings)
    val sb = StringBuilder()
    sb.appendLine("type,date,platform,start,end,online_min,active_min,base,tips,gross,miles,orders,zone,est_fuel,est_depreciation,profit,category,amount,note")
    data.shifts.sortedBy { it.start }.forEach { s ->
        val m = a.metrics(s)
        sb.appendLine(listOf("shift", s.date, s.platform, s.start.toLocalTime(), s.end.toLocalTime(), s.elapsedMinutes,
            s.activeMinutes ?: "", s.basePayCents / 100.0, s.tipsCents / 100.0, s.grossCents / 100.0, s.miles, s.deliveries,
            s.zone, m.fuelCents / 100.0, m.depreciationCents / 100.0, m.profitCents / 100.0, "", "", s.note).joinToString(",") { csv(it) })
    }
    data.expenses.sortedBy { it.date }.forEach { e ->
        sb.appendLine((listOf("expense", e.date) + List(14) { "" } + listOf(e.category.label, e.amountCents / 100.0, e.note)).joinToString(",") { csv(it) })
    }
    val dir = File(ctx.cacheDir, "exports").apply { mkdirs() }
    val f = File(dir, "gigledger.csv").apply { writeText(sb.toString()) }
    val uri = FileProvider.getUriForFile(ctx, ctx.packageName + ".files", f)
    val send = Intent(Intent.ACTION_SEND).setType("text/csv").putExtra(Intent.EXTRA_STREAM, uri)
        .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
    ctx.startActivity(Intent.createChooser(send, "Export GigLedger data"))
}
