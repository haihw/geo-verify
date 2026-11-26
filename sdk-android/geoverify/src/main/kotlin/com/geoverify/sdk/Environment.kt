package com.geoverify.sdk

/**
 * The GeoVerify backend a [GeoVerifyConfiguration] talks to.
 *
 * Use [PRODUCTION] for released apps, [SANDBOX] for integration testing against non-production tenants, and
 * [Custom] for a self-hosted or local backend.
 *
 * Security: every environment uses HTTPS. [Custom] accepts `http` only for loopback hosts (`localhost`,
 * `127.0.0.1`, `::1`) so a backend running on the developer's machine can be used during development; any
 * other `http` URL makes the configuration invalid and every verification returns
 * `UnableToVerify(CONFIGURATION_INVALID)`. The SDK never follows HTTP redirects.
 *
 * Example:
 * ```kotlin
 * val env = if (BuildConfig.DEBUG) Environment.SANDBOX else Environment.PRODUCTION
 * ```
 */
public sealed class Environment {

    /**
     * The production verification service. Requires a live client key (`pk_live_…`).
     */
    public data object PRODUCTION : Environment()

    /**
     * The sandbox verification service, for integration testing. Decisions are produced by the same rules as
     * production but against sandbox tenant data. Do not gate real business actions on sandbox results.
     */
    public data object SANDBOX : Environment()

    /**
     * A backend at a custom base URL, for example a self-hosted deployment or a local development server.
     *
     * The SDK appends the protocol paths (`/v1/challenges`, `/v1/verifications`) to [url], so a URL with a
     * path prefix such as `https://geo.example.com/api` is allowed.
     *
     * Platform limitation: Android 9+ blocks cleartext traffic by default. To use `http://localhost` (for
     * example through `adb reverse`) the app must also allow cleartext for that host in its network security
     * configuration.
     *
     * Example:
     * ```kotlin
     * Environment.Custom("http://127.0.0.1:8080") // local development only
     * ```
     *
     * @property url Absolute base URL. Must be `https`, or `http` with a loopback host. Validated by
     *   [GeoVerify.initialize]; an invalid value does not throw but makes every verification return
     *   `UnableToVerify(CONFIGURATION_INVALID)`.
     */
    public data class Custom(public val url: String) : Environment()
}
