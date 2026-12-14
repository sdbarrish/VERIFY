package com.gigledger.core

import java.time.DayOfWeek
import java.time.LocalDate
import java.time.LocalDateTime
import java.time.temporal.TemporalAdjusters
import kotlin.math.roundToLong

/** Profit figures for one shift, after estimated vehicle costs. */
data class ShiftMetrics(
    val shift: Shift,
    val fuelCents: Long,
    val depreciationCents: Long,
) {
    val grossCents get() = shift.grossCents
    val vehicleCostCents get() = fuelCents + depreciationCents
    val profitCents get() = grossCents - vehicleCostCents
}

/** Totals over a set of shifts and expenses. All rates are null when the divisor is zero. */
data class Summary(
    val shiftCount: Int,
    val grossCents: Long,
    val tipsCents: Long,
    val estFuelCents: Long,
    val estDepreciationCents: Long,
    /** Logged non-vehicle expenses (tolls, parking, phone…). Fuel and car costs are estimated per mile instead. */
    val otherExpenseCents: Long,
    val elapsedMinutes: Long,
    val activeMinutes: Long,
    /** Elapsed minutes of only those shifts that report active time, so active % compares like with like. */
    val elapsedMinutesWithActive: Long,
    /** Gross of only those shifts that report active time, so active $/hr isn't inflated by shifts without it. */
    val grossCentsWithActive: Long,
    val miles: Double,
    val deliveries: Int,
) {
    val profitCents get() = grossCents - estFuelCents - estDepreciationCents - otherExpenseCents

    /** Gross per hour of total logged-in time, waiting included. */
    val actualHourlyCents: Long? get() = perHour(grossCents, elapsedMinutes)

    /** Profit (after fuel, depreciation and expenses) per hour of logged-in time: what the work really pays. */
    val trueHourlyCents: Long? get() = perHour(profitCents, elapsedMinutes)

    /** Gross per hour of time on deliveries only: what the apps advertise. */
    val activeHourlyCents: Long? get() = perHour(grossCentsWithActive, activeMinutes)

    val grossPerMileCents: Long? get() = if (miles > 0) (grossCents / miles).roundToLong() else null

    /** Share of logged-in time spent on deliveries, 0–1. */
    val activeShare: Double? get() =
        if (elapsedMinutesWithActive > 0) activeMinutes.toDouble() / elapsedMinutesWithActive else null

    companion object {
        fun perHour(cents: Long, minutes: Long): Long? =
            if (minutes > 0) (cents * 60.0 / minutes).roundToLong() else null
    }
}

data class DayProfit(val date: LocalDate, val grossCents: Long, val profitCents: Long, val minutes: Long)

data class HourBucket(val hour: Int, val minutesWorked: Double, val profitCents: Double) {
    val hourlyCents: Long? get() = if (minutesWorked >= 1) (profitCents * 60 / minutesWorked).roundToLong() else null
}

data class GroupStat(val key: String, val summary: Summary)

data class GoalProgress(val goalCents: Long, val earnedCents: Long, val daysLeft: Int) {
    val fraction: Double get() = if (goalCents <= 0) 1.0 else (earnedCents.toDouble() / goalCents).coerceIn(0.0, 1.0)
    val remainingCents: Long get() = (goalCents - earnedCents).coerceAtLeast(0)
    /** Profit needed per remaining day (including today) to hit the goal. */
    val neededPerDayCents: Long get() = if (daysLeft <= 0) remainingCents else remainingCents / daysLeft
}

data class TaxEstimate(
    val grossCents: Long,
    val deductionsCents: Long,
    val netProfitCents: Long,
    val selfEmploymentTaxCents: Long,
    val incomeTaxCents: Long,
) {
    val totalCents get() = selfEmploymentTaxCents + incomeTaxCents
    /** Fraction of each gross dollar to set aside. */
    val setAsideRate: Double get() = if (grossCents > 0) totalCents.toDouble() / grossCents else 0.0
}

data class DateRange(val start: LocalDate, val endInclusive: LocalDate) {
    operator fun contains(d: LocalDate) = !d.isBefore(start) && !d.isAfter(endInclusive)

    companion object {
        fun week(today: LocalDate, startsOn: DayOfWeek): DateRange {
            val s = today.with(TemporalAdjusters.previousOrSame(startsOn))
            return DateRange(s, s.plusDays(6))
        }
        fun month(today: LocalDate) = DateRange(today.withDayOfMonth(1), today.with(TemporalAdjusters.lastDayOfMonth()))
        fun year(today: LocalDate) = DateRange(today.withDayOfYear(1), today.with(TemporalAdjusters.lastDayOfYear()))
    }
}

class Analytics(private val settings: Settings) {

    fun metrics(shift: Shift): ShiftMetrics {
        val fuel = if (settings.mpg > 0) shift.miles / settings.mpg * settings.gasPriceCentsPerGallon else 0.0
        val dep = shift.miles * settings.depreciationCentsPerMile
        return ShiftMetrics(shift, fuel.roundToLong(), dep.roundToLong())
    }

    fun summarize(shifts: List<Shift>, expenses: List<Expense> = emptyList()): Summary {
        val m = shifts.map(::metrics)
        return Summary(
            shiftCount = shifts.size,
            grossCents = shifts.sumOf { it.grossCents },
            tipsCents = shifts.sumOf { it.tipsCents },
            estFuelCents = m.sumOf { it.fuelCents },
            estDepreciationCents = m.sumOf { it.depreciationCents },
            // Fuel and car costs are already estimated per mile; counting the receipts too would double-count them.
            otherExpenseCents = expenses.filterNot { it.category.isVehicle }.sumOf { it.amountCents },
            elapsedMinutes = shifts.sumOf { it.elapsedMinutes },
            activeMinutes = shifts.sumOf { (it.activeMinutes ?: 0).toLong() },
            elapsedMinutesWithActive = shifts.filter { it.activeMinutes != null }.sumOf { it.elapsedMinutes },
            grossCentsWithActive = shifts.filter { it.activeMinutes != null }.sumOf { it.grossCents },
            miles = shifts.sumOf { it.miles },
            deliveries = shifts.sumOf { it.deliveries },
        )
    }

    fun summarize(range: DateRange, shifts: List<Shift>, expenses: List<Expense>): Summary =
        summarize(shifts.filter { it.date in range }, expenses.filter { it.date in range })

    /** Profit for each day of [range], days without work included as zero. */
    fun daily(range: DateRange, shifts: List<Shift>): List<DayProfit> {
        val byDay = shifts.filter { it.date in range }.groupBy { it.date }
        return generateSequence(range.start) { it.plusDays(1) }
            .takeWhile { !it.isAfter(range.endInclusive) }
            .map { day ->
                val list = byDay[day].orEmpty()
                DayProfit(day, list.sumOf { it.grossCents }, list.sumOf { metrics(it).profitCents }, list.sumOf { it.elapsedMinutes })
            }.toList()
    }

    /**
     * Profit per hour for each clock hour (0–23). Each shift's profit is spread evenly over the
     * minutes it covers, so a 5–9 pm shift adds to the 17, 18, 19 and 20 buckets.
     */
    fun byHourOfDay(shifts: List<Shift>): List<HourBucket> {
        val minutes = DoubleArray(24)
        val profit = DoubleArray(24)
        for (s in shifts) {
            val total = s.elapsedMinutes
            if (total <= 0) continue
            val perMinute = metrics(s).profitCents.toDouble() / total
            var t: LocalDateTime = s.start
            while (t.isBefore(s.end)) {
                val nextHour = t.withMinute(0).withSecond(0).withNano(0).plusHours(1)
                val sliceEnd = if (nextHour.isBefore(s.end)) nextHour else s.end
                val mins = java.time.Duration.between(t, sliceEnd).seconds / 60.0
                minutes[t.hour] += mins
                profit[t.hour] += mins * perMinute
                t = sliceEnd
            }
        }
        return (0 until 24).map { HourBucket(it, minutes[it], profit[it]) }
    }

    fun byZone(shifts: List<Shift>): List<GroupStat> =
        group(shifts) { it.zone.trim().ifEmpty { "Unspecified" } }

    fun byPlatform(shifts: List<Shift>): List<GroupStat> = group(shifts) { it.platform.trim() }

    fun byDayOfWeek(shifts: List<Shift>): List<GroupStat> = group(shifts) { it.date.dayOfWeek.name }

    private fun group(shifts: List<Shift>, key: (Shift) -> String): List<GroupStat> =
        shifts.groupBy(key)
            .map { (k, v) -> GroupStat(k, summarize(v)) }
            .sortedByDescending { it.summary.trueHourlyCents ?: Long.MIN_VALUE }

    fun weeklyGoal(today: LocalDate, shifts: List<Shift>, expenses: List<Expense>): GoalProgress {
        val week = DateRange.week(today, settings.weekStartsOn)
        val earned = summarize(week, shifts, expenses).profitCents
        val daysLeft = (week.endInclusive.toEpochDay() - today.toEpochDay() + 1).toInt()
        return GoalProgress(settings.weeklyGoalCents, earned, daysLeft)
    }

    /**
     * Rough US federal estimate for a sole proprietor. Standard mileage replaces fuel, repairs,
     * insurance and car payments; actual-expense mode deducts those receipts and the estimated depreciation instead.
     * Self-employment tax: 15.3 % of 92.35 % of profit (ignores the Social Security wage cap).
     * Income tax: [Settings.incomeTaxRate] on profit minus half the SE tax.
     */
    fun taxes(shifts: List<Shift>, expenses: List<Expense>): TaxEstimate {
        val gross = shifts.sumOf { it.grossCents }
        val miles = shifts.sumOf { it.miles }
        val nonVehicle = expenses.filterNot { it.category.isVehicle }.sumOf { it.amountCents }
        val vehicle = when (settings.deductionMethod) {
            DeductionMethod.STANDARD_MILEAGE -> (miles * settings.irsMileageRateCents).roundToLong()
            DeductionMethod.ACTUAL_EXPENSES ->
                expenses.filter { it.category.isVehicle }.sumOf { it.amountCents } +
                    shifts.sumOf { metrics(it).depreciationCents }
        }
        val deductions = nonVehicle + vehicle
        val profit = (gross - deductions).coerceAtLeast(0)
        val se = (profit * 0.9235 * 0.153).roundToLong()
        val income = ((profit - se / 2.0) * settings.incomeTaxRate).roundToLong().coerceAtLeast(0)
        return TaxEstimate(gross, deductions, profit, se, income)
    }

    companion object {
        /** US estimated-tax due dates for a tax year (weekend shifts ignored). */
        fun quarterlyDueDates(year: Int): List<LocalDate> = listOf(
            LocalDate.of(year, 4, 15), LocalDate.of(year, 6, 15),
            LocalDate.of(year, 9, 15), LocalDate.of(year + 1, 1, 15),
        )
    }
}

object Money {
    fun format(cents: Long): String {
        val sign = if (cents < 0) "-" else ""
        val a = kotlin.math.abs(cents)
        return "%s$%,d.%02d".format(sign, a / 100, a % 100)
    }
    fun format(cents: Long?): String = cents?.let(::format) ?: "—"

    /** Parses "12", "12.5", "$1,234.56" into cents. Returns null for anything else. */
    fun parse(text: String): Long? {
        val t = text.trim().removePrefix("$").replace(",", "")
        if (t.isEmpty()) return null
        return t.toBigDecimalOrNull()?.movePointRight(2)?.setScale(0, java.math.RoundingMode.HALF_UP)?.toLong()
    }
}
