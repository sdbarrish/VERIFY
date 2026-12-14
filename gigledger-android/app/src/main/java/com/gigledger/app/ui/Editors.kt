package com.gigledger.app.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExposedDropdownMenuBox
import androidx.compose.material3.ExposedDropdownMenuDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.MenuAnchorType
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.gigledger.core.Expense
import com.gigledger.core.ExpenseCategory
import com.gigledger.core.Money
import com.gigledger.core.Shift
import java.time.LocalDate
import java.time.LocalDateTime
import java.time.LocalTime
import java.util.Locale
import java.util.UUID

val PLATFORM_SUGGESTIONS = listOf("DoorDash", "Instacart", "Uber Eats", "Uber", "Lyft", "Grubhub", "Spark", "Amazon Flex", "Shipt")

private fun centsText(c: Long) = if (c == 0L) "" else String.format(Locale.US, "%.2f", c / 100.0)

fun newShift(): Shift {
    val end = LocalDateTime.now().withSecond(0).withNano(0)
    return Shift(UUID.randomUUID().toString(), "", end.minusHours(4), end, null, 0.0, 0, 0)
}

@Composable
fun ShiftEditor(initial: Shift, title: String, onSave: (Shift) -> Unit, onDismiss: () -> Unit, onDelete: (() -> Unit)? = null) {
    var platform by remember { mutableStateOf(initial.platform) }
    var date by remember { mutableStateOf(initial.start.toLocalDate().toString()) }
    var start by remember { mutableStateOf(initial.start.toLocalTime().toString().take(5)) }
    var end by remember { mutableStateOf(initial.end.toLocalTime().toString().take(5)) }
    var active by remember { mutableStateOf(initial.activeMinutes?.toString().orEmpty()) }
    var miles by remember { mutableStateOf(if (initial.miles == 0.0) "" else initial.miles.toString()) }
    var base by remember { mutableStateOf(centsText(initial.basePayCents)) }
    var tips by remember { mutableStateOf(centsText(initial.tipsCents)) }
    var orders by remember { mutableStateOf(if (initial.deliveries == 0) "" else initial.deliveries.toString()) }
    var zone by remember { mutableStateOf(initial.zone) }
    var error by remember { mutableStateOf<String?>(null) }

    fun build(): Shift? {
        val d = runCatching { LocalDate.parse(date.trim()) }.getOrNull() ?: return null.also { error = "Date must look like 2026-12-14" }
        val st = runCatching { LocalTime.parse(start.trim().padStart(5, '0')) }.getOrNull() ?: return null.also { error = "Start time must look like 17:30" }
        val et = runCatching { LocalTime.parse(end.trim().padStart(5, '0')) }.getOrNull() ?: return null.also { error = "End time must look like 21:15" }
        val s = LocalDateTime.of(d, st)
        var e = LocalDateTime.of(d, et)
        if (!e.isAfter(s)) e = e.plusDays(1) // finished after midnight
        val act = active.trim().takeIf { it.isNotEmpty() }?.let { it.toIntOrNull() ?: return null.also { error = "Active time is in whole minutes" } }
        if (act != null && act > java.time.Duration.between(s, e).toMinutes()) { error = "Active time can't be longer than the shift"; return null }
        if (platform.isBlank()) { error = "Which app was this?"; return null }
        return initial.copy(
            platform = platform.trim(), start = s, end = e, activeMinutes = act,
            miles = miles.trim().toDoubleOrNull() ?: 0.0,
            basePayCents = Money.parse(base) ?: 0, tipsCents = Money.parse(tips) ?: 0,
            deliveries = orders.trim().toIntOrNull() ?: 0, zone = zone.trim(),
        )
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                Suggest("App", platform, PLATFORM_SUGGESTIONS) { platform = it }
                Field("Date", date, { date = it }, placeholder = "2026-12-14")
                Row {
                    Field("Start", start, { start = it }, Modifier.weight(1f), placeholder = "17:00")
                    Spacer(Modifier.width(8.dp))
                    Field("End", end, { end = it }, Modifier.weight(1f), placeholder = "21:00")
                }
                Field("Active minutes (on deliveries)", active, { active = it }, number = true, placeholder = "optional")
                Row {
                    Field("Base pay $", base, { base = it }, Modifier.weight(1f), number = true)
                    Spacer(Modifier.width(8.dp))
                    Field("Tips $", tips, { tips = it }, Modifier.weight(1f), number = true)
                }
                Row {
                    Field("Miles", miles, { miles = it }, Modifier.weight(1f), number = true)
                    Spacer(Modifier.width(8.dp))
                    Field("Orders", orders, { orders = it }, Modifier.weight(1f), number = true)
                }
                Field("Area / zone", zone, { zone = it }, placeholder = "e.g. Downtown")
                error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            }
        },
        confirmButton = { TextButton(onClick = { build()?.let(onSave) }) { Text("Save") } },
        dismissButton = {
            Row {
                if (onDelete != null) TextButton(onClick = onDelete) { Text("Delete", color = MaterialTheme.colorScheme.error) }
                TextButton(onClick = onDismiss) { Text("Cancel") }
            }
        },
    )
}

@Composable
fun ExpenseEditor(initial: Expense?, onSave: (Expense) -> Unit, onDismiss: () -> Unit, onDelete: (() -> Unit)? = null) {
    var date by remember { mutableStateOf((initial?.date ?: LocalDate.now()).toString()) }
    var category by remember { mutableStateOf(initial?.category ?: ExpenseCategory.FUEL) }
    var amount by remember { mutableStateOf(initial?.let { centsText(it.amountCents) }.orEmpty()) }
    var note by remember { mutableStateOf(initial?.note.orEmpty()) }
    var error by remember { mutableStateOf<String?>(null) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(if (initial == null) "Add expense" else "Edit expense") },
        text = {
            Column {
                Suggest("Category", category.label, ExpenseCategory.entries.map { it.label }, readOnly = true) { l ->
                    category = ExpenseCategory.entries.first { it.label == l }
                }
                Field("Amount $", amount, { amount = it }, number = true)
                Field("Date", date, { date = it })
                Field("Note", note, { note = it })
                if (category.isVehicle) Text(
                    "Tracked for taxes. Dashboard profit already estimates fuel and wear per mile, so this isn't subtracted again there.",
                    style = MaterialTheme.typography.bodySmall,
                )
                error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            }
        },
        confirmButton = {
            TextButton(onClick = {
                val d = runCatching { LocalDate.parse(date.trim()) }.getOrNull()
                val c = Money.parse(amount)
                when {
                    d == null -> error = "Date must look like 2026-12-14"
                    c == null || c <= 0 -> error = "Enter an amount"
                    else -> onSave(Expense(initial?.id ?: UUID.randomUUID().toString(), d, category, c, note.trim()))
                }
            }) { Text("Save") }
        },
        dismissButton = {
            Row {
                if (onDelete != null) TextButton(onClick = onDelete) { Text("Delete", color = MaterialTheme.colorScheme.error) }
                TextButton(onClick = onDismiss) { Text("Cancel") }
            }
        },
    )
}

/** Text field with a drop-down of suggestions. With [readOnly] it acts as a plain picker. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun Suggest(label: String, value: String, options: List<String>, readOnly: Boolean = false, onChange: (String) -> Unit) {
    var open by remember { mutableStateOf(false) }
    ExposedDropdownMenuBox(expanded = open, onExpandedChange = { open = it }) {
        OutlinedTextField(
            value = value, onValueChange = { onChange(it); open = true }, readOnly = readOnly, singleLine = true,
            label = { Text(label) },
            trailingIcon = { ExposedDropdownMenuDefaults.TrailingIcon(expanded = open) },
            modifier = Modifier.menuAnchor(if (readOnly) MenuAnchorType.PrimaryNotEditable else MenuAnchorType.PrimaryEditable),
        )
        val shown = if (readOnly) options else options.filter { it.contains(value, ignoreCase = true) }
        if (shown.isNotEmpty()) ExposedDropdownMenu(expanded = open, onDismissRequest = { open = false }) {
            shown.forEach { o -> DropdownMenuItem(text = { Text(o) }, onClick = { onChange(o); open = false }) }
        }
    }
}
