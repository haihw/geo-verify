package com.example.geoapp

import android.content.Context
import com.geoverify.sdk.Environment
import com.geoverify.sdk.GeoVerify
import com.geoverify.sdk.GeoVerifyConfiguration
import com.geoverify.sdk.VerificationLevel

/** The sample's SDK configuration and the saved backend URL. Main thread only. */
object SampleConfig {
    /**
     * Loopback, not 10.0.2.2: the SDK allows plain http only to localhost, 127.0.0.1 and ::1. After
     * `adb reverse tcp:8080 tcp:8080`, 127.0.0.1:8080 on the emulator (or a USB-connected phone) reaches
     * `cd backend && npm start` on the development machine.
     */
    const val DEFAULT_BACKEND_URL: String = "http://127.0.0.1:8080"

    /** The throwaway public client key of the `demo` tenant in backend/config/dev.json. Not a secret. */
    const val CLIENT_KEY: String = "pk_test_localdev"

    private const val PREFS = "geoverify-sample"
    private const val KEY_BACKEND_URL = "backend_url"

    private var configuredUrl: String? = null

    fun savedBackendUrl(context: Context): String =
        prefs(context).getString(KEY_BACKEND_URL, null) ?: DEFAULT_BACKEND_URL

    /** Saves [url] and (re)initialises the SDK when it changed. */
    fun apply(context: Context, url: String) {
        if (url != savedBackendUrl(context)) prefs(context).edit().putString(KEY_BACKEND_URL, url).apply()
        if (url == configuredUrl) return
        // An invalid URL (or http to a non-loopback host) does not throw: every verification then
        // returns UnableToVerify(CONFIGURATION_INVALID), which the screen explains.
        GeoVerify.initialize(
            context,
            GeoVerifyConfiguration(
                clientKey = CLIENT_KEY,
                environment = Environment.Custom(url),
                verificationLevel = VerificationLevel.STANDARD,
                playIntegrityCloudProjectNumber = BuildConfig.PLAY_INTEGRITY_CLOUD_PROJECT_NUMBER.takeIf { it > 0 },
            ),
        )
        configuredUrl = url
    }

    private fun prefs(context: Context) = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
}
