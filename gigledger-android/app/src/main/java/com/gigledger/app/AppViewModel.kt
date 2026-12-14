package com.gigledger.app

import android.app.Application
import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.net.Uri
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.gigledger.core.Expense
import com.gigledger.core.ExtractionException
import com.gigledger.core.ScreenshotExtractor
import com.gigledger.core.ScreenshotImage
import com.gigledger.core.Settings
import com.gigledger.core.Shift
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.File
import java.time.LocalDate

/** State of a screenshot scan. [drafts] are shown for review before anything is saved. */
sealed interface ScanState {
    data object Idle : ScanState
    data object Working : ScanState
    data class Review(val drafts: List<Shift>) : ScanState
    data class Failed(val message: String) : ScanState
}

class AppViewModel(app: Application) : AndroidViewModel(app) {
    private val store = Store(File(app.filesDir, "gigledger.json"))
    private val prefs = app.getSharedPreferences("secrets", Context.MODE_PRIVATE)

    private val _data = MutableStateFlow(AppData())
    val data: StateFlow<AppData> = _data.asStateFlow()

    private val _scan = MutableStateFlow<ScanState>(ScanState.Idle)
    val scan: StateFlow<ScanState> = _scan.asStateFlow()

    private val _apiKey = MutableStateFlow(prefs.getString(KEY_API, "").orEmpty())
    val apiKey: StateFlow<String> = _apiKey.asStateFlow()

    init {
        viewModelScope.launch { _data.value = withContext(Dispatchers.IO) { store.load() } }
    }

    private fun mutate(change: (AppData) -> AppData) {
        _data.update(change)
        val snapshot = _data.value
        viewModelScope.launch(Dispatchers.IO) { store.save(snapshot) }
    }

    fun upsertShift(s: Shift) = mutate { d -> d.copy(shifts = (d.shifts.filterNot { it.id == s.id } + s).sortedByDescending { it.start }) }
    fun upsertShifts(list: List<Shift>) = mutate { d ->
        val ids = list.map { it.id }.toSet()
        d.copy(shifts = (d.shifts.filterNot { it.id in ids } + list).sortedByDescending { it.start })
    }
    fun deleteShift(id: String) = mutate { d -> d.copy(shifts = d.shifts.filterNot { it.id == id }) }
    fun upsertExpense(e: Expense) = mutate { d -> d.copy(expenses = (d.expenses.filterNot { it.id == e.id } + e).sortedByDescending { it.date }) }
    fun deleteExpense(id: String) = mutate { d -> d.copy(expenses = d.expenses.filterNot { it.id == id }) }
    fun updateSettings(s: Settings) = mutate { it.copy(settings = s) }

    fun setApiKey(key: String) {
        val k = key.trim()
        prefs.edit().putString(KEY_API, k).apply()
        _apiKey.value = k
    }

    fun scan(uris: List<Uri>) {
        if (uris.isEmpty()) return
        val key = _apiKey.value
        if (key.isBlank()) {
            _scan.value = ScanState.Failed("Add your Anthropic API key in Settings to read screenshots.")
            return
        }
        _scan.value = ScanState.Working
        viewModelScope.launch {
            _scan.value = try {
                val drafts = withContext(Dispatchers.IO) {
                    val images = uris.take(MAX_IMAGES).map { loadImage(it) }
                    ScreenshotExtractor(key).extract(images, LocalDate.now()).map { it.toShift(LocalDate.now()) }
                }
                if (drafts.isEmpty()) ScanState.Failed("No completed shifts found in those screenshots.")
                else ScanState.Review(drafts)
            } catch (e: ExtractionException) {
                ScanState.Failed(e.message ?: "Couldn't read the screenshots.")
            } catch (e: Exception) {
                ScanState.Failed("Couldn't read the screenshots: ${e.message}")
            }
        }
    }

    fun updateDraft(index: Int, s: Shift) = _scan.update { st ->
        if (st is ScanState.Review) st.copy(drafts = st.drafts.toMutableList().also { it[index] = s }) else st
    }
    fun removeDraft(index: Int) = _scan.update { st ->
        if (st is ScanState.Review) {
            val left = st.drafts.toMutableList().also { it.removeAt(index) }
            if (left.isEmpty()) ScanState.Idle else st.copy(drafts = left)
        } else st
    }
    fun saveDrafts() {
        val st = _scan.value
        if (st is ScanState.Review) upsertShifts(st.drafts)
        _scan.value = ScanState.Idle
    }
    fun dismissScan() { _scan.value = ScanState.Idle }

    /**
     * Decodes and re-encodes as JPEG so the upload stays well under the API's 5 MB per-image limit.
     * Tall phone screenshots keep their full width so small text stays readable.
     */
    private fun loadImage(uri: Uri): ScreenshotImage {
        val cr = getApplication<Application>().contentResolver
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        cr.openInputStream(uri).use { BitmapFactory.decodeStream(it, null, bounds) }
        var sample = 1
        while (maxOf(bounds.outWidth, bounds.outHeight) / sample > MAX_EDGE * 2) sample *= 2
        val bmp = cr.openInputStream(uri).use {
            BitmapFactory.decodeStream(it, null, BitmapFactory.Options().apply { inSampleSize = sample })
        } ?: throw ExtractionException("That file isn't an image.")
        val longEdge = maxOf(bmp.width, bmp.height)
        val scaled = if (longEdge > MAX_EDGE) {
            val f = MAX_EDGE.toFloat() / longEdge
            Bitmap.createScaledBitmap(bmp, (bmp.width * f).toInt(), (bmp.height * f).toInt(), true)
        } else bmp
        val out = ByteArrayOutputStream()
        scaled.compress(Bitmap.CompressFormat.JPEG, 88, out)
        return ScreenshotImage(out.toByteArray(), "image/jpeg")
    }

    companion object {
        private const val KEY_API = "anthropic_api_key"
        const val MAX_IMAGES = 5
        private const val MAX_EDGE = 2400
    }
}
