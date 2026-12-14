package com.gigledger.app.ui

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.DocumentScanner
import androidx.compose.material3.ExtendedFloatingActionButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.gigledger.app.AppData
import com.gigledger.app.AppViewModel
import com.gigledger.core.Analytics
import com.gigledger.core.Expense
import com.gigledger.core.Shift
import com.gigledger.core.Source
import java.time.format.DateTimeFormatter
import java.util.Locale

private val dayFmt = DateTimeFormatter.ofPattern("EEE MMM d")
private val timeFmt = DateTimeFormatter.ofPattern("h:mm a")

@Composable
fun LogScreen(data: AppData, vm: AppViewModel, modifier: Modifier = Modifier) {
    var seg by rememberSaveable { mutableIntStateOf(0) }
    var editingShift by remember { mutableStateOf<Shift?>(null) }
    var newShiftDraft by remember { mutableStateOf<Shift?>(null) }
    var editingExpense by remember { mutableStateOf<Expense?>(null) }
    var addingExpense by remember { mutableStateOf(false) }
    val picker = rememberLauncherForActivityResult(
        ActivityResultContracts.PickMultipleVisualMedia(AppViewModel.MAX_IMAGES)
    ) { uris -> vm.scan(uris) }
    val a = Analytics(data.settings)

    Box(modifier.fillMaxSize()) {
        Column(Modifier.fillMaxSize()) {
            SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth().padding(16.dp)) {
                listOf("Shifts (${data.shifts.size})", "Expenses (${data.expenses.size})").forEachIndexed { i, l ->
                    SegmentedButton(selected = seg == i, onClick = { seg = i }, shape = SegmentedButtonDefaults.itemShape(i, 2)) { Text(l) }
                }
            }
            if (seg == 0) {
                Row(Modifier.padding(horizontal = 16.dp)) {
                    OutlinedButton(onClick = { newShiftDraft = newShift() }) { Text("Add manually") }
                }
                LazyColumn(Modifier.fillMaxSize()) {
                    items(data.shifts, key = { it.id }) { s ->
                        val m = a.metrics(s)
                        val sum = a.summarize(listOf(s))
                        ListItem(
                            modifier = Modifier.clickable { editingShift = s },
                            headlineContent = { Text("${s.platform} · ${money(s.grossCents)}") },
                            supportingContent = {
                                Text(
                                    "${s.start.format(dayFmt)}, ${s.start.format(timeFmt)}–${s.end.format(timeFmt)}" +
                                        (if (s.zone.isNotBlank()) " · ${s.zone}" else "") +
                                        "\nProfit ${money(m.profitCents)} · ${money(sum.trueHourlyCents)}/hr true" +
                                        (sum.activeHourlyCents?.let { " · ${money(it)}/hr active" } ?: "") +
                                        String.format(Locale.US, " · %.1f mi", s.miles)
                                )
                            },
                            trailingContent = { if (s.source == Source.SCREENSHOT) Icon(Icons.Filled.DocumentScanner, "From screenshot") },
                        )
                        HorizontalDivider()
                    }
                    item { Spacer(Modifier.padding(48.dp)) }
                }
            } else {
                LazyColumn(Modifier.fillMaxSize()) {
                    items(data.expenses, key = { it.id }) { e ->
                        ListItem(
                            modifier = Modifier.clickable { editingExpense = e },
                            headlineContent = { Text("${e.category.label} · ${money(e.amountCents)}") },
                            supportingContent = { Text(e.date.format(dayFmt) + if (e.note.isNotBlank()) " · ${e.note}" else "") },
                        )
                        HorizontalDivider()
                    }
                    item { Spacer(Modifier.padding(48.dp)) }
                }
            }
        }

        ExtendedFloatingActionButton(
            onClick = {
                if (seg == 0) picker.launch(PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly))
                else addingExpense = true
            },
            icon = { Icon(if (seg == 0) Icons.Filled.DocumentScanner else Icons.Filled.Add, null) },
            text = { Text(if (seg == 0) "Scan screenshots" else "Add expense") },
            modifier = Modifier.align(Alignment.BottomEnd).padding(16.dp),
        )
    }

    newShiftDraft?.let { s ->
        ShiftEditor(s, "Add shift", onSave = { vm.upsertShift(it); newShiftDraft = null }, onDismiss = { newShiftDraft = null })
    }
    editingShift?.let { s ->
        ShiftEditor(s, "Edit shift", onSave = { vm.upsertShift(it); editingShift = null }, onDismiss = { editingShift = null },
            onDelete = { vm.deleteShift(s.id); editingShift = null })
    }
    if (addingExpense) ExpenseEditor(null, onSave = { vm.upsertExpense(it); addingExpense = false }, onDismiss = { addingExpense = false })
    editingExpense?.let { e ->
        ExpenseEditor(e, onSave = { vm.upsertExpense(it); editingExpense = null }, onDismiss = { editingExpense = null },
            onDelete = { vm.deleteExpense(e.id); editingExpense = null })
    }
}

@Composable
fun ReviewScreen(drafts: List<Shift>, onChange: (Int, Shift) -> Unit, onRemove: (Int) -> Unit, onSave: () -> Unit, onCancel: () -> Unit) {
    var editing by remember { mutableStateOf<Int?>(null) }
    Column(Modifier.fillMaxSize().padding(16.dp)) {
        Spacer(Modifier.padding(top = 24.dp))
        Text("Check what was read", style = MaterialTheme.typography.headlineSmall)
        Text("Tap a shift to fix anything before saving. Fields the screenshot didn't show are left blank or zero.",
            style = MaterialTheme.typography.bodyMedium)
        LazyColumn(Modifier.weight(1f)) {
            items(drafts.size) { i ->
                val s = drafts[i]
                ListItem(
                    modifier = Modifier.clickable { editing = i },
                    headlineContent = { Text("${s.platform} · ${money(s.grossCents)} (tips ${money(s.tipsCents)})") },
                    supportingContent = {
                        Text("${s.start.format(dayFmt)}, ${s.start.format(timeFmt)}–${s.end.format(timeFmt)} · online ${hours(s.elapsedMinutes)}" +
                            " · active ${s.activeMinutes?.let { hours(it.toLong()) } ?: "not shown"}" +
                            String.format(Locale.US, " · %.1f mi · %d orders", s.miles, s.deliveries) +
                            (if (s.zone.isNotBlank()) " · ${s.zone}" else ""))
                    },
                    trailingContent = { androidx.compose.material3.TextButton(onClick = { onRemove(i) }) { Text("Drop") } },
                )
                HorizontalDivider()
            }
        }
        Row(Modifier.fillMaxWidth().padding(bottom = 24.dp), horizontalArrangement = androidx.compose.foundation.layout.Arrangement.End) {
            OutlinedButton(onClick = onCancel) { Text("Discard") }
            Spacer(Modifier.width(8.dp))
            androidx.compose.material3.Button(onClick = onSave) { Text("Save ${drafts.size} shift(s)") }
        }
    }
    editing?.let { i ->
        ShiftEditor(drafts[i], "Fix shift", onSave = { onChange(i, it); editing = null }, onDismiss = { editing = null })
    }
}
