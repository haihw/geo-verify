package com.geoverify.sdk.internal.core

/** Identity of this SDK build, as reported in evidence and HTTP headers (protocol §4, §6, §10). */
internal object SdkInfo {
    const val VERSION: String = "0.1.0"
    const val NAME: String = "geoverify-android"
    const val PLATFORM: String = "android"
    const val OS_NAME: String = "Android"
    const val SDK_HEADER: String = "$PLATFORM/$VERSION"
    const val USER_AGENT: String = "GeoVerify-Android/$VERSION"
}
