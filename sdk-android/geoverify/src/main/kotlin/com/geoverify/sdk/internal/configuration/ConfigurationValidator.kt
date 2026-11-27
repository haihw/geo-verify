package com.geoverify.sdk.internal.configuration

import com.geoverify.sdk.Environment
import com.geoverify.sdk.GeoVerifyConfiguration
import com.geoverify.sdk.VerificationLevel
import com.geoverify.sdk.VerificationOptions
import java.net.URI

/** A configuration that passed validation, with the base URL resolved. */
internal data class ResolvedConfiguration(
    val clientKey: String,
    /** Absolute base URL without a trailing slash. */
    val baseUrl: String,
    val verificationLevel: VerificationLevel,
    val playIntegrityCloudProjectNumber: Long?,
)

/** Validates a [GeoVerifyConfiguration] without throwing (sdk-api.md "Initialisation"). */
internal object ConfigurationValidator {
    const val PRODUCTION_BASE_URL: String = "https://api.geoverify.example"
    const val SANDBOX_BASE_URL: String = "https://sandbox.api.geoverify.example"

    private val LOOPBACK_HOSTS = setOf("localhost", "127.0.0.1", "::1", "[::1]")

    /** Returns the resolved configuration, or null when it is invalid. */
    fun validate(configuration: GeoVerifyConfiguration): ResolvedConfiguration? {
        val key = configuration.clientKey.trim()
        if (key.isEmpty()) return null
        // A secret key in an app would leak it to anyone who unpacks the APK. Refuse it outright.
        if (key.startsWith("sk_")) return null
        // It travels in an HTTP header: printable ASCII only.
        if (key.any { it.code <= 0x20 || it.code > 0x7e }) return null

        val projectNumber = configuration.playIntegrityCloudProjectNumber
        if (projectNumber != null && projectNumber <= 0) return null

        val baseUrl = when (val env = configuration.environment) {
            Environment.PRODUCTION -> PRODUCTION_BASE_URL
            Environment.SANDBOX -> SANDBOX_BASE_URL
            is Environment.Custom -> validateCustomUrl(env.url) ?: return null
        }
        return ResolvedConfiguration(key, baseUrl, configuration.verificationLevel, projectNumber)
    }

    /** HTTPS only, except `http` for loopback hosts (protocol §10). */
    fun validateCustomUrl(url: String): String? {
        val uri = try {
            URI(url.trim())
        } catch (e: Exception) {
            return null
        }
        if (!uri.isAbsolute || uri.isOpaque) return null
        val host = uri.host?.lowercase() ?: return null
        if (host.isEmpty() || uri.rawUserInfo != null || uri.rawQuery != null || uri.rawFragment != null) return null
        when (uri.scheme?.lowercase()) {
            "https" -> Unit
            "http" -> if (host !in LOOPBACK_HOSTS) return null
            else -> return null
        }
        return uri.toString().trimEnd('/')
    }

    /** True when [url] may be requested: HTTPS, or plain HTTP to a loopback host. Checked again per request. */
    fun isAllowedRequestUrl(url: String): Boolean = validateCustomUrl(url) != null

    /** `context` / `subject` of [VerificationOptions] (protocol §4): unreserved URL characters, 1 to 128 of them. */
    private val BINDING_VALUE = Regex("[A-Za-z0-9._~:-]{1,128}")

    /** True when [options] can be sent: positive timeout, and `context` / `subject` either null or well-formed. */
    fun isValid(options: VerificationOptions): Boolean =
        options.timeoutMillis > 0 && isValidBindingValue(options.context) && isValidBindingValue(options.subject)

    /** Null (not sent) or a whole-string match of [BINDING_VALUE]; no trimming, so `"abc\n"` is invalid. */
    fun isValidBindingValue(value: String?): Boolean = value == null || BINDING_VALUE.matches(value)
}
