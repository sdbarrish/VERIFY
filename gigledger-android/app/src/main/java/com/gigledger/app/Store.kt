package com.gigledger.app

import com.gigledger.core.DeductionMethod
import com.gigledger.core.Expense
import com.gigledger.core.ExpenseCategory
import com.gigledger.core.Settings
import com.gigledger.core.Shift
import com.gigledger.core.Source
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.time.DayOfWeek
import java.time.LocalDate
import java.time.LocalDateTime

data class AppData(
    val shifts: List<Shift> = emptyList(),
    val expenses: List<Expense> = emptyList(),
    val settings: Settings = Settings(),
)

/**
 * Keeps everything in one JSON file in app-private storage. Writes go to a temp file first and
 * are then renamed, so a crash mid-write can't leave a half-written file.
 */
class Store(private val file: File) {

    fun load(): AppData {
        if (!file.exists()) return AppData()
        return runCatching { decode(JSONObject(file.readText())) }.getOrElse { AppData() }
    }

    fun save(data: AppData) {
        val tmp = File(file.parentFile, file.name + ".tmp")
        tmp.writeText(encode(data).toString())
        if (!tmp.renameTo(file)) { file.delete(); tmp.renameTo(file) }
    }

    private fun encode(d: AppData) = JSONObject().apply {
        put("version", 1)
        put("shifts", JSONArray(d.shifts.map { s ->
            JSONObject()
                .put("id", s.id).put("platform", s.platform)
                .put("start", s.start.toString()).put("end", s.end.toString())
                .put("activeMinutes", s.activeMinutes ?: JSONObject.NULL)
                .put("miles", s.miles).put("base", s.basePayCents).put("tips", s.tipsCents)
                .put("deliveries", s.deliveries).put("zone", s.zone)
                .put("source", s.source.name).put("note", s.note)
        }))
        put("expenses", JSONArray(d.expenses.map { e ->
            JSONObject().put("id", e.id).put("date", e.date.toString())
                .put("category", e.category.name).put("amount", e.amountCents).put("note", e.note)
        }))
        val st = d.settings
        put("settings", JSONObject()
            .put("mpg", st.mpg).put("gas", st.gasPriceCentsPerGallon)
            .put("depreciation", st.depreciationCentsPerMile).put("irsRate", st.irsMileageRateCents)
            .put("method", st.deductionMethod.name).put("incomeTax", st.incomeTaxRate)
            .put("weeklyGoal", st.weeklyGoalCents).put("weekStart", st.weekStartsOn.name))
    }

    private fun decode(o: JSONObject): AppData {
        val shifts = o.optJSONArray("shifts").objects().map { j ->
            Shift(
                id = j.getString("id"), platform = j.getString("platform"),
                start = LocalDateTime.parse(j.getString("start")), end = LocalDateTime.parse(j.getString("end")),
                activeMinutes = if (j.isNull("activeMinutes")) null else j.getInt("activeMinutes"),
                miles = j.optDouble("miles", 0.0), basePayCents = j.optLong("base"), tipsCents = j.optLong("tips"),
                deliveries = j.optInt("deliveries"), zone = j.optString("zone"),
                source = runCatching { Source.valueOf(j.optString("source")) }.getOrDefault(Source.MANUAL),
                note = j.optString("note"),
            )
        }
        val expenses = o.optJSONArray("expenses").objects().map { j ->
            Expense(
                id = j.getString("id"), date = LocalDate.parse(j.getString("date")),
                category = runCatching { ExpenseCategory.valueOf(j.getString("category")) }.getOrDefault(ExpenseCategory.OTHER),
                amountCents = j.getLong("amount"), note = j.optString("note"),
            )
        }
        val d = Settings()
        val s = o.optJSONObject("settings")
        val settings = if (s == null) d else Settings(
            mpg = s.optDouble("mpg", d.mpg),
            gasPriceCentsPerGallon = s.optLong("gas", d.gasPriceCentsPerGallon),
            depreciationCentsPerMile = s.optLong("depreciation", d.depreciationCentsPerMile),
            irsMileageRateCents = s.optDouble("irsRate", d.irsMileageRateCents),
            deductionMethod = runCatching { DeductionMethod.valueOf(s.getString("method")) }.getOrDefault(d.deductionMethod),
            incomeTaxRate = s.optDouble("incomeTax", d.incomeTaxRate),
            weeklyGoalCents = s.optLong("weeklyGoal", d.weeklyGoalCents),
            weekStartsOn = runCatching { DayOfWeek.valueOf(s.getString("weekStart")) }.getOrDefault(d.weekStartsOn),
        )
        return AppData(shifts, expenses, settings)
    }

    private fun JSONArray?.objects(): List<JSONObject> =
        if (this == null) emptyList() else (0 until length()).map { getJSONObject(it) }
}
