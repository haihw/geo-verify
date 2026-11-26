package com.geoverify.sdk.internal.core

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.withContext

/** App and OS identity reported in the challenge request and the evidence `app`/`device` sections. */
internal data class DeviceSnapshot(
    val appId: String,
    val appVersion: String?,
    val osVersion: String,
    val model: String?,
)

internal fun interface DeviceInfoProvider {
    suspend fun snapshot(): DeviceSnapshot
}

/** Reads package name, version (`"versionName (versionCode)"`), `Build.VERSION.RELEASE` and `Build.MODEL`. */
internal class AndroidDeviceInfoProvider(
    private val context: Context,
    private val ioDispatcher: CoroutineDispatcher,
) : DeviceInfoProvider {

    @Volatile private var cached: DeviceSnapshot? = null

    override suspend fun snapshot(): DeviceSnapshot = cached ?: withContext(ioDispatcher) {
        DeviceSnapshot(
            appId = context.packageName,
            appVersion = appVersion()?.take(64),
            osVersion = (Build.VERSION.RELEASE ?: Build.VERSION.SDK_INT.toString()).take(32),
            model = Build.MODEL?.take(64),
        )
    }.also { cached = it }

    private fun appVersion(): String? = try {
        val pm = context.packageManager
        val info = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getPackageInfo(context.packageName, PackageManager.PackageInfoFlags.of(0))
        } else {
            @Suppress("DEPRECATION")
            pm.getPackageInfo(context.packageName, 0)
        }
        val code = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            info.longVersionCode
        } else {
            @Suppress("DEPRECATION")
            info.versionCode.toLong()
        }
        info.versionName?.let { "$it ($code)" } ?: code.toString()
    } catch (e: Exception) {
        null
    }
}
