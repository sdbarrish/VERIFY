package com.gigledger.app.ui

import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.AccountBalance
import androidx.compose.material.icons.filled.Dashboard
import androidx.compose.material.icons.filled.Insights
import androidx.compose.material.icons.filled.ListAlt
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.gigledger.app.AppViewModel
import com.gigledger.app.ScanState

private enum class Tab(val label: String, val icon: ImageVector) {
    HOME("Home", Icons.Filled.Dashboard),
    INSIGHTS("Insights", Icons.Filled.Insights),
    LOG("Log", Icons.Filled.ListAlt),
    TAXES("Taxes", Icons.Filled.AccountBalance),
    SETTINGS("Settings", Icons.Filled.Settings),
}

@Composable
fun GigLedgerApp(vm: AppViewModel) {
    GigTheme {
        val data by vm.data.collectAsStateWithLifecycle()
        val scan by vm.scan.collectAsStateWithLifecycle()
        val apiKey by vm.apiKey.collectAsStateWithLifecycle()
        var tab by rememberSaveable { mutableIntStateOf(0) }

        val current = scan
        if (current is ScanState.Review) {
            ReviewScreen(current.drafts, onChange = vm::updateDraft, onRemove = vm::removeDraft,
                onSave = vm::saveDrafts, onCancel = vm::dismissScan)
            return@GigTheme
        }

        Scaffold(
            bottomBar = {
                NavigationBar {
                    Tab.entries.forEachIndexed { i, t ->
                        NavigationBarItem(selected = tab == i, onClick = { tab = i },
                            icon = { Icon(t.icon, null) }, label = { Text(t.label) })
                    }
                }
            },
        ) { pad ->
            val m = Modifier.padding(pad)
            when (Tab.entries[tab]) {
                Tab.HOME -> DashboardScreen(data, m)
                Tab.INSIGHTS -> InsightsScreen(data, m)
                Tab.LOG -> LogScreen(data, vm, m)
                Tab.TAXES -> TaxScreen(data, m)
                Tab.SETTINGS -> SettingsScreen(data, apiKey, vm, m)
            }
        }

        when (current) {
            ScanState.Working -> AlertDialog(
                onDismissRequest = {}, confirmButton = {},
                icon = { CircularProgressIndicator() },
                title = { Text("Reading screenshots…") },
                text = { Text("Pulling out pay, tips, miles, and online vs. active time.") },
            )
            is ScanState.Failed -> AlertDialog(
                onDismissRequest = vm::dismissScan,
                confirmButton = { TextButton(onClick = vm::dismissScan) { Text("OK") } },
                title = { Text("Scan didn't work") }, text = { Text(current.message) },
            )
            else -> Unit
        }
    }
}
