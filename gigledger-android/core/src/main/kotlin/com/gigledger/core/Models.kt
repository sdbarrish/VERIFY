package com.gigledger.core

import java.time.Duration
import java.time.LocalDate
import java.time.LocalDateTime

/** Where a shift record came from. */
enum class Source { MANUAL, SCREENSHOT }

/**
 * One block of work on one platform (a "dash", "batch session", "online session").
 *
 * The app's key distinction:
 *  - elapsed time = [start] → [end], everything you were logged in, including waiting;
 *  - active time  = [activeMinutes], time actually on an offer or delivery.
 * Money is held in cents so totals add up exactly.
 */
data class Shift(
    val id: String,
    val platform: String,
    val start: LocalDateTime,
    val end: LocalDateTime,
    /** Minutes on an active offer or delivery. Null when the platform doesn't report it. */
    val activeMinutes: Int?,
    val miles: Double,
    val basePayCents: Long,
    val tipsCents: Long,
    val deliveries: Int = 0,
    /** Free-text area or zone, e.g. "Downtown" or "North Austin". */
    val zone: String = "",
    val source: Source = Source.MANUAL,
    val note: String = "",
) {
    val date: LocalDate get() = start.toLocalDate()
    val grossCents: Long get() = basePayCents + tipsCents
    val elapsedMinutes: Long get() = Duration.between(start, end).toMinutes().coerceAtLeast(0)
}

enum class ExpenseCategory(val label: String, val isVehicle: Boolean) {
    FUEL("Fuel", true),
    MAINTENANCE("Maintenance & repairs", true),
    INSURANCE("Auto insurance", true),
    VEHICLE_PAYMENT("Car payment / lease", true),
    TOLLS("Tolls", false),
    PARKING("Parking", false),
    PHONE("Phone & data", false),
    SUPPLIES("Bags & supplies", false),
    OTHER("Other", false),
}

data class Expense(
    val id: String,
    val date: LocalDate,
    val category: ExpenseCategory,
    val amountCents: Long,
    val note: String = "",
)

/** How vehicle costs are claimed on a US Schedule C. */
enum class DeductionMethod { STANDARD_MILEAGE, ACTUAL_EXPENSES }

data class Settings(
    /** Vehicle fuel economy, used to estimate fuel cost for each shift. */
    val mpg: Double = 25.0,
    val gasPriceCentsPerGallon: Long = 330,
    /**
     * Wear and value loss per mile. A rough default: a $25,000 car that loses about
     * $15,000 over 100,000 miles is 15¢/mile.
     */
    val depreciationCentsPerMile: Long = 15,
    /** IRS standard mileage rate in cents. 72.5¢ for 2026; check yours each year. */
    val irsMileageRateCents: Double = 72.5,
    val deductionMethod: DeductionMethod = DeductionMethod.STANDARD_MILEAGE,
    /** Combined federal + state income tax rate you expect, as a fraction (0.12 = 12 %). */
    val incomeTaxRate: Double = 0.12,
    val weeklyGoalCents: Long = 100_000,
    /** Work week start, for "this week" figures. */
    val weekStartsOn: java.time.DayOfWeek = java.time.DayOfWeek.MONDAY,
)
