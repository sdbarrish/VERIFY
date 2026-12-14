package com.gigledger.core

import java.time.LocalDate
import java.time.LocalDateTime
import java.time.LocalTime
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class AnalyticsTest {
    private val settings = Settings(mpg = 25.0, gasPriceCentsPerGallon = 300, depreciationCentsPerMile = 10, irsMileageRateCents = 70.0, incomeTaxRate = 0.10, weeklyGoalCents = 50_000)
    private val a = Analytics(settings)
    private val day = LocalDate.of(2026, 12, 9) // Wednesday

    private fun shift(startH: Int, endH: Int, active: Int?, miles: Double, base: Long, tips: Long, zone: String = "", platform: String = "A", d: LocalDate = day) =
        Shift("x", platform, LocalDateTime.of(d, LocalTime.of(startH, 0)), LocalDateTime.of(d, LocalTime.of(endH, 0)), active, miles, base, tips, zone = zone)

    @Test fun actualVersusActiveHourly() {
        // 4 h online, 2.5 h active, $100 gross, 50 mi → fuel 600¢, depreciation 500¢.
        val s = a.summarize(listOf(shift(17, 21, 150, 50.0, 7000, 3000)))
        assertEquals(10_000, s.grossCents)
        assertEquals(600, s.estFuelCents)
        assertEquals(500, s.estDepreciationCents)
        assertEquals(8_900, s.profitCents)
        assertEquals(2_500, s.actualHourlyCents) // $100 / 4 h
        assertEquals(2_225, s.trueHourlyCents) // $89 / 4 h
        assertEquals(4_000, s.activeHourlyCents) // $100 / 2.5 h
        assertEquals(200, s.grossPerMileCents)
        assertEquals(0.625, s.activeShare)
    }

    @Test fun vehicleReceiptsAreNotDoubleCounted() {
        val e = listOf(Expense("1", day, ExpenseCategory.FUEL, 4000), Expense("2", day, ExpenseCategory.PARKING, 500))
        val s = a.summarize(listOf(shift(9, 10, null, 0.0, 2000, 0)), e)
        assertEquals(500, s.otherExpenseCents)
        assertNull(s.activeHourlyCents)
        assertNull(s.activeShare)
    }

    @Test fun activeHourlyIgnoresShiftsWithoutActiveTime() {
        // One shift reports 60 active minutes on $30; the other ($50) reports none and must not count.
        val s = a.summarize(listOf(shift(9, 11, 60, 0.0, 3000, 0), shift(12, 14, null, 0.0, 5000, 0)))
        assertEquals(3_000, s.activeHourlyCents)
        assertEquals(0.5, s.activeShare)
    }

    @Test fun hourBucketsSplitAcrossHours() {
        // 17:00–19:00, profit $40 spread evenly → $20 in hours 17 and 18.
        val b = a.byHourOfDay(listOf(shift(17, 19, null, 0.0, 4000, 0)))
        assertEquals(2_000, b[17].hourlyCents)
        assertEquals(2_000, b[18].hourlyCents)
        assertNull(b[19].hourlyCents)
    }

    @Test fun zonesRankedByActualHourly() {
        val z = a.byZone(listOf(shift(9, 11, null, 0.0, 3000, 0, "North"), shift(12, 13, null, 0.0, 3000, 0, "South")))
        assertEquals(listOf("South", "North"), z.map { it.key })
    }

    @Test fun weeklyGoal() {
        val g = a.weeklyGoal(day, listOf(shift(9, 10, null, 0.0, 20_000, 0)), emptyList())
        assertEquals(20_000, g.earnedCents)
        assertEquals(5, g.daysLeft) // Wed..Sun
        assertEquals(6_000, g.neededPerDayCents)
    }

    @Test fun taxesStandardMileage() {
        val t = a.taxes(listOf(shift(9, 10, null, 100.0, 100_000, 0)), listOf(Expense("1", day, ExpenseCategory.FUEL, 9_999)))
        assertEquals(7_000, t.deductionsCents) // 100 mi × 70¢; fuel receipt excluded
        assertEquals(93_000, t.netProfitCents)
        assertEquals(Math.round(93_000 * 0.9235 * 0.153), t.selfEmploymentTaxCents)
    }

    @Test fun moneyParsing() {
        assertEquals(123_456, Money.parse("$1,234.56"))
        assertEquals(1_250, Money.parse("12.5"))
        assertNull(Money.parse("abc"))
        assertEquals("-$1,234.05", Money.format(-123_405))
    }

    @Test fun parsesModelJson() {
        val json = """{"shifts":[{"platform":"DoorDash","date":"2026-12-08","start_time":"17:05","end_time":"21:40",
            "elapsed_minutes":275,"active_minutes":168,"base_pay":52.25,"tips":61.5,"total_pay":113.75,"miles":48.2,
            "deliveries":9,"zone":"Downtown"},{"platform":"Instacart","date":null,"start_time":null,"end_time":"23:30",
            "elapsed_minutes":null,"active_minutes":90,"base_pay":null,"tips":20,"total_pay":55,"miles":null,"deliveries":2,"zone":null}]}"""
        val r = ScreenshotExtractor.parse(json)
        assertEquals(2, r.size)
        val s = r[0].toShift(day)
        assertEquals(275, s.elapsedMinutes)
        assertEquals(168, s.activeMinutes)
        assertEquals(11_375, s.grossCents)
        val s2 = r[1].toShift(day)
        assertEquals(day, s2.date)
        assertEquals(3_500, s2.basePayCents)
        assertEquals(90, s2.elapsedMinutes) // only active time known
    }
}
