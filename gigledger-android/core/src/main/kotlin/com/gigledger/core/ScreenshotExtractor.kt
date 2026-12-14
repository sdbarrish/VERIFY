package com.gigledger.core

import com.anthropic.client.AnthropicClient
import com.anthropic.client.okhttp.AnthropicOkHttpClient
import com.anthropic.core.JsonValue
import com.anthropic.models.beta.AnthropicBeta
import com.anthropic.models.beta.messages.BetaBase64ImageSource
import com.anthropic.models.beta.messages.BetaContentBlockParam
import com.anthropic.models.beta.messages.BetaImageBlockParam
import com.anthropic.models.beta.messages.BetaJsonOutputFormat
import com.anthropic.models.beta.messages.BetaOutputConfig
import com.anthropic.models.beta.messages.BetaTextBlockParam
import com.anthropic.models.beta.messages.MessageCreateParams
import com.fasterxml.jackson.databind.JsonNode
import com.fasterxml.jackson.databind.ObjectMapper
import java.time.LocalDate
import java.time.LocalDateTime
import java.time.LocalTime
import java.util.Base64
import java.util.UUID

/** One screenshot to read. [mediaType] is "image/jpeg", "image/png" or "image/webp". */
class ScreenshotImage(val bytes: ByteArray, val mediaType: String)

/** What Claude read from the screenshots. Every field may be missing; the user reviews it before saving. */
data class ExtractedShift(
    val platform: String?,
    val date: LocalDate?,
    val startTime: LocalTime?,
    val endTime: LocalTime?,
    val elapsedMinutes: Int?,
    val activeMinutes: Int?,
    val basePayCents: Long?,
    val tipsCents: Long?,
    val totalPayCents: Long?,
    val miles: Double?,
    val deliveries: Int?,
    val zone: String?,
) {
    /**
     * Fills the gaps to make a saveable shift. When only a duration is shown, the shift is placed
     * ending at [fallbackEnd] (or at the start time plus the duration).
     */
    fun toShift(fallbackDate: LocalDate, fallbackEnd: LocalTime = LocalTime.of(21, 0)): Shift {
        val day = date ?: fallbackDate
        var start = startTime?.let { LocalDateTime.of(day, it) }
        var end = endTime?.let { LocalDateTime.of(day, it) }
        val minutes = (elapsedMinutes ?: activeMinutes ?: 0).toLong()
        when {
            start != null && end != null -> if (end.isBefore(start)) end = end.plusDays(1) // past midnight
            start != null -> end = start.plusMinutes(minutes)
            end != null -> start = end.minusMinutes(minutes)
            else -> { end = LocalDateTime.of(day, fallbackEnd); start = end.minusMinutes(minutes) }
        }
        // If the screen shows only the total, treat the part we can't split as base pay.
        val tips = tipsCents ?: 0
        val base = basePayCents ?: ((totalPayCents ?: 0) - tips).coerceAtLeast(0)
        return Shift(
            id = UUID.randomUUID().toString(),
            platform = platform?.takeIf { it.isNotBlank() } ?: "Other",
            start = start!!, end = end!!,
            activeMinutes = activeMinutes,
            miles = miles ?: 0.0,
            basePayCents = base, tipsCents = tips,
            deliveries = deliveries ?: 0,
            zone = zone.orEmpty(),
            source = Source.SCREENSHOT,
        )
    }
}

class ExtractionException(message: String, cause: Throwable? = null) : Exception(message, cause)

/**
 * Reads gig-app earnings screenshots with Claude and returns structured shift data.
 *
 * Runs a blocking network call: call it off the main thread.
 */
class ScreenshotExtractor(private val client: AnthropicClient) {

    constructor(apiKey: String) : this(AnthropicOkHttpClient.builder().apiKey(apiKey).build())

    fun extract(images: List<ScreenshotImage>, today: LocalDate = LocalDate.now()): List<ExtractedShift> {
        require(images.isNotEmpty()) { "No screenshots" }
        val content = images.map { img ->
            BetaContentBlockParam.ofImage(
                BetaImageBlockParam.builder()
                    .source(
                        BetaBase64ImageSource.builder()
                            .mediaType(BetaBase64ImageSource.MediaType.of(img.mediaType))
                            .data(Base64.getEncoder().encodeToString(img.bytes))
                            .build()
                    ).build()
            )
        } + BetaContentBlockParam.ofText(
            BetaTextBlockParam.builder()
                .text("Today is $today. Extract every completed shift or session shown in these screenshots.")
                .build()
        )

        val params = MessageCreateParams.builder()
            .model(MODEL)
            .maxTokens(16000L)
            .system(SYSTEM_PROMPT)
            .addUserMessageOfContentBlockParams(content)
            .outputConfig(
                BetaOutputConfig.builder()
                    .effort(BetaOutputConfig.Effort.LOW)
                    .format(BetaJsonOutputFormat.builder().schema(schema()).build())
                    .build()
            )
            // If Opus declines the request, the server retries on a fallback model.
            .addBeta(AnthropicBeta.SERVER_SIDE_FALLBACK_2026_07_01)
            .fallbacksDefault()
            .build()

        val response = try {
            client.beta().messages().create(params)
        } catch (e: Exception) {
            throw ExtractionException("Couldn't reach Claude: ${e.message}", e)
        }
        val stop = response.stopReason().map { it.toString() }.orElse("")
        if (stop == "refusal") throw ExtractionException("Claude declined to read these images.")
        if (stop == "max_tokens") throw ExtractionException("The answer was cut off. Try fewer screenshots at once.")
        val json = response.content().mapNotNull { b -> b.text().map { it.text() }.orElse(null) }.joinToString("")
        if (json.isBlank()) throw ExtractionException("Claude returned no data.")
        return parse(json)
    }

    companion object {
        const val MODEL = "claude-opus-5-5"

        private val SYSTEM_PROMPT = """
            You read screenshots from gig-work apps (food and grocery delivery, rideshare, courier) and
            turn the earnings shown into data. A screenshot may be a session or dash summary, a daily
            or weekly earnings page, or a single trip receipt.

            Report one entry per work session. If the image shows a weekly total with daily rows, report
            one entry per day. Never invent values: use null for anything not visible.

            - platform: the app's name as shown or as recognised from its layout.
            - date: ISO yyyy-MM-dd. Resolve "Today", "Yesterday" or a weekday from today's date.
            - start_time / end_time: 24-hour HH:mm when shown.
            - elapsed_minutes: total time online, logged in or "dash time".
            - active_minutes: time on offers, trips or deliveries only ("active time", "time on
              delivery", "engaged time"). Keep it separate from elapsed time; this difference matters.
            - base_pay: platform pay, including promotions and peak pay. tips: customer tips.
              total_pay: the total shown. Amounts in dollars as numbers, without symbols.
            - miles: distance driven, converted to miles if shown in km.
            - deliveries: number of orders, trips or batches.
            - zone: the area, zone or city name if shown.
        """.trimIndent()

        private fun nullable(type: String) = mapOf("type" to listOf(type, "null"))

        private fun schema(): BetaJsonOutputFormat.Schema {
            val shiftProps = linkedMapOf(
                "platform" to nullable("string"),
                "date" to nullable("string"),
                "start_time" to nullable("string"),
                "end_time" to nullable("string"),
                "elapsed_minutes" to nullable("integer"),
                "active_minutes" to nullable("integer"),
                "base_pay" to nullable("number"),
                "tips" to nullable("number"),
                "total_pay" to nullable("number"),
                "miles" to nullable("number"),
                "deliveries" to nullable("integer"),
                "zone" to nullable("string"),
            )
            val shift = mapOf(
                "type" to "object",
                "properties" to shiftProps,
                "required" to shiftProps.keys.toList(),
                "additionalProperties" to false,
            )
            return BetaJsonOutputFormat.Schema.builder()
                .putAdditionalProperty("type", JsonValue.from("object"))
                .putAdditionalProperty("properties", JsonValue.from(mapOf("shifts" to mapOf("type" to "array", "items" to shift))))
                .putAdditionalProperty("required", JsonValue.from(listOf("shifts")))
                .putAdditionalProperty("additionalProperties", JsonValue.from(false))
                .build()
        }

        private val mapper = ObjectMapper()

        /** Parses the model's JSON. Public for tests. */
        fun parse(json: String): List<ExtractedShift> {
            val root = try { mapper.readTree(json) } catch (e: Exception) {
                throw ExtractionException("Claude's answer wasn't valid JSON.", e)
            }
            return root.path("shifts").map { n ->
                ExtractedShift(
                    platform = n.str("platform"),
                    date = n.str("date")?.let { runCatching { LocalDate.parse(it) }.getOrNull() },
                    startTime = n.str("start_time")?.let(::time),
                    endTime = n.str("end_time")?.let(::time),
                    elapsedMinutes = n.num("elapsed_minutes")?.toInt(),
                    activeMinutes = n.num("active_minutes")?.toInt(),
                    basePayCents = n.num("base_pay")?.let(::cents),
                    tipsCents = n.num("tips")?.let(::cents),
                    totalPayCents = n.num("total_pay")?.let(::cents),
                    miles = n.num("miles"),
                    deliveries = n.num("deliveries")?.toInt(),
                    zone = n.str("zone"),
                )
            }
        }

        private fun JsonNode.str(f: String) = get(f)?.takeIf { it.isTextual }?.asText()?.trim()?.takeIf { it.isNotEmpty() }
        private fun JsonNode.num(f: String) = get(f)?.takeIf { it.isNumber }?.asDouble()
        private fun cents(d: Double) = Math.round(d * 100)
        private fun time(s: String) = runCatching { LocalTime.parse(if (s.length == 4) "0$s" else s) }.getOrNull()
    }
}
