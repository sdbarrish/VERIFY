# GigLedger: profit tracker for gig workers (Android)

Screenshot your earnings in DoorDash, Instacart, Uber or any other gig app, share the image to GigLedger, and it
pulls out the numbers for you. Then it works out what the work actually paid.

The key figure is **total time online versus time on deliveries**. The apps advertise pay per active hour.
GigLedger also shows pay per hour of everything you were logged in, waiting included, and profit per hour after
fuel and wear on the car.

## Features

| | |
|---|---|
| **Screenshot import** | Pick up to 5 screenshots, or share them into the app from the gallery. Claude reads pay, tips, miles, orders, zone, start and end times, total online time and active time. You review and edit every shift before it's saved. |
| **Three hourly rates** | *Active $/hr* (gross ÷ delivery time), *Actual $/hr* (gross ÷ all time online), *True $/hr* (profit ÷ all time online). It also shows what share of your online time was unpaid waiting. |
| **Per-mile and cost estimates** | Gross per mile, plus estimated fuel (miles ÷ MPG × gas price) and depreciation (miles × your ¢/mile) for every shift. |
| **Daily profit** | Bar chart of profit for each day of the week. |
| **Weekly goal** | Progress bar and the profit you need per remaining day. |
| **Best hours** | Each shift's profit is spread over the clock hours it covers, and hours are ranked by true $/hr. |
| **Best areas, apps, weekdays** | Tables ranked by true $/hr, with active $/hr, $/mile and hours. |
| **Expenses** | Fuel, maintenance, insurance, tolls, parking, phone, supplies. |
| **Tax set-aside** | Self-employment tax and an income-tax estimate, standard-mileage or actual-expense method, and the next quarterly due date. |
| **CSV export** | Every shift and expense, through Android's share sheet. |

## Project layout

```
core/   Plain Kotlin (JVM): data models, all calculations, and the Claude screenshot extractor. Unit-tested.
app/    Android app: Jetpack Compose UI, JSON-file storage, photo picker and share target.
```

## Build

You need Android Studio (Ladybug or newer) or the Android SDK with platform 35.

```bash
./gradlew :app:assembleDebug          # APK at app/build/outputs/apk/debug/
./gradlew :core:test                  # calculation and parsing tests
```

Or open the `gigledger-android` folder in Android Studio and press Run.

Stack: Kotlin 2.0.21, AGP 8.7.3, Compose BOM 2024.12.01, Material 3, minSdk 26, targetSdk 35.

## Screenshot reading (Claude)

`core/.../ScreenshotExtractor.kt` sends the images to the Anthropic Messages API with the official Java SDK
(`com.anthropic:anthropic-java`). It uses model `claude-opus-5-5`, low effort and a strict JSON schema for
structured output, so the reply always parses. It has a server-side refusal fallback, and missing fields come
back as `null` rather than guesses.

For this prototype, each user pastes their own Anthropic API key under **Settings → Screenshot reading**, and it is
stored only on the phone. **Before you sell this as a subscription, move the API call to your own backend.** The app
would upload screenshots to your server, and your server would call Claude with your key. That keeps the key out of
the APK and lets you meter usage per subscriber.

## Calculations

All in `core/src/main/kotlin/com/gigledger/core/Analytics.kt`.

- **Profit** = gross − estimated fuel − estimated depreciation − non-vehicle expenses. Fuel and car receipts are kept
  for taxes but not subtracted again here, because the per-mile estimates already cover them.
- **Tax estimate**: SE tax = profit × 92.35 % × 15.3 %. Income tax = (profit − ½ SE tax) × your rate. Standard
  mileage uses the IRS rate you set (default 72.5¢ for 2026; check it each year). This is a planning estimate,
  not tax advice.
