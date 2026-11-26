package com.geoverify.sdk.internal.core

import android.content.Context
import com.google.android.gms.common.ConnectionResult
import com.google.android.gms.common.GoogleApiAvailability
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/** Whether Google Play services can be used on this device (Fused Location, Play Integrity). */
internal fun interface PlayServicesAvailability {
    suspend fun isAvailable(): Boolean
}

/**
 * Asks [GoogleApiAvailability] once per process (the answer only changes when Play services is installed or
 * updated) on the IO dispatcher, since the check talks to the package manager.
 *
 * Devices without Google Play services (or with a version too old for the client libraries) report
 * unavailable; the SDK then uses the platform LocationManager and sends no attestation (reduced assurance).
 */
internal class AndroidPlayServicesAvailability(
    private val context: Context,
    private val ioDispatcher: CoroutineDispatcher,
) : PlayServicesAvailability {
    private val mutex = Mutex()

    @Volatile private var cached: Boolean? = null

    override suspend fun isAvailable(): Boolean {
        cached?.let { return it }
        return mutex.withLock {
            cached ?: withContext(ioDispatcher) {
                try {
                    GoogleApiAvailability.getInstance().isGooglePlayServicesAvailable(context) == ConnectionResult.SUCCESS
                } catch (e: Exception) {
                    false
                }
            }.also { cached = it }
        }
    }
}
