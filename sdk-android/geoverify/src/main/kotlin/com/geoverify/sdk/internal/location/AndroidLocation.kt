package com.geoverify.sdk.internal.location

import android.Manifest
import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.location.Location
import android.location.LocationListener
import android.location.LocationManager
import android.os.Build
import android.os.Bundle
import android.os.HandlerThread
import com.geoverify.sdk.internal.core.PlayServicesAvailability
import com.geoverify.sdk.internal.evidence.LocationPermission
import com.geoverify.sdk.internal.evidence.UnavailableReason
import com.google.android.gms.location.LocationCallback
import com.google.android.gms.location.LocationRequest
import com.google.android.gms.location.LocationResult
import com.google.android.gms.location.LocationServices
import com.google.android.gms.location.Priority
import java.util.concurrent.Executor
import java.util.concurrent.atomic.AtomicBoolean

/** Permission and location-setting checks (no ContextCompat: `Context.checkSelfPermission` exists since API 23). */
internal class AndroidLocationAccess(private val context: Context) : LocationAccess {

    override fun permission(): LocationPermission = when {
        context.checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED ->
            LocationPermission.PRECISE
        context.checkSelfPermission(Manifest.permission.ACCESS_COARSE_LOCATION) == PackageManager.PERMISSION_GRANTED ->
            LocationPermission.APPROXIMATE
        else -> LocationPermission.DENIED
    }

    override fun isLocationEnabled(): Boolean {
        val manager = context.getSystemService(LocationManager::class.java) ?: return false
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                manager.isLocationEnabled
            } else {
                manager.isProviderEnabled(LocationManager.GPS_PROVIDER) ||
                    manager.isProviderEnabled(LocationManager.NETWORK_PROVIDER)
            }
        } catch (e: Exception) {
            false
        }
    }
}

/** Converts an [android.location.Location] to a [RawFix], reading optional fields only when the OS says they are valid. */
internal object AndroidFixMapper {

    fun toRawFix(location: Location): RawFix {
        val api26 = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
        return RawFix(
            latitude = location.latitude,
            longitude = location.longitude,
            horizontalAccuracyM = if (location.hasAccuracy()) location.accuracy.toPlainDouble() else null,
            altitudeM = if (location.hasAltitude()) location.altitude else null,
            verticalAccuracyM = if (api26 && location.hasVerticalAccuracy()) location.verticalAccuracyMeters.toPlainDouble() else null,
            speedMps = if (location.hasSpeed()) location.speed.toPlainDouble() else null,
            speedAccuracyMps = if (api26 && location.hasSpeedAccuracy()) location.speedAccuracyMetersPerSecond.toPlainDouble() else null,
            bearingDeg = if (location.hasBearing()) location.bearing.toPlainDouble() else null,
            bearingAccuracyDeg = if (api26 && location.hasBearingAccuracy()) location.bearingAccuracyDegrees.toPlainDouble() else null,
            timeMillis = location.time,
            elapsedRealtimeNanos = location.elapsedRealtimeNanos,
            provider = FixMapper.providerCode(location.provider),
            simulated = isMock(location),
        )
    }

    @Suppress("DEPRECATION")
    private fun isMock(location: Location): Boolean =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) location.isMock else location.isFromMockProvider

    /** 6.5f -> 6.5 rather than 6.5 with float noise such as 0.30000001192092896 for 0.3f. */
    private fun Float.toPlainDouble(): Double = toString().toDouble()
}

private val DirectExecutor = Executor { it.run() }

/** Google Play services Fused Location Provider. */
internal class FusedFixSource(private val context: Context) : FixSource {

    @SuppressLint("MissingPermission") // The orchestrator checked the permission; a revocation throws SecurityException.
    override fun start(request: FixRequest, sink: FixSink): FixRegistration {
        val client = LocationServices.getFusedLocationProviderClient(context)
        val priority = if (request.precise) Priority.PRIORITY_HIGH_ACCURACY else Priority.PRIORITY_BALANCED_POWER_ACCURACY
        val locationRequest = LocationRequest.Builder(priority, request.intervalMs)
            .setMinUpdateIntervalMillis(request.intervalMs / 2)
            .setMaxUpdateAgeMillis(request.maxFixAgeMs)
            .setDurationMillis(request.durationMs)
            .setWaitForAccurateLocation(false)
            .build()
        val stopped = AtomicBoolean(false)
        val callback = object : LocationCallback() {
            override fun onLocationResult(result: LocationResult) {
                if (stopped.get()) return
                result.locations.forEach { sink.onFix(AndroidFixMapper.toRawFix(it)) }
            }
        }
        client.requestLocationUpdates(locationRequest, DirectExecutor, callback)
            .addOnFailureListener(DirectExecutor) { error ->
                if (!stopped.get()) {
                    sink.onError(if (error is SecurityException) UnavailableReason.PERMISSION_DENIED else UnavailableReason.ERROR)
                }
            }
        return FixRegistration {
            if (stopped.compareAndSet(false, true)) client.removeLocationUpdates(callback)
        }
    }
}

/**
 * Platform [LocationManager] (GPS and network providers), used when Google Play services is unavailable or the
 * Fused provider fails. GPS needs FINE permission; with COARSE only, the network provider is used.
 *
 * Callbacks run on a dedicated HandlerThread (never the main thread), which is quit when updates stop.
 */
internal class PlatformFixSource(private val context: Context) : FixSource {

    @SuppressLint("MissingPermission")
    override fun start(request: FixRequest, sink: FixSink): FixRegistration {
        val manager = context.getSystemService(LocationManager::class.java)
            ?: throw IllegalStateException("LocationManager unavailable")
        val providers = buildList {
            if (request.precise && manager.isProviderEnabledSafe(LocationManager.GPS_PROVIDER)) add(LocationManager.GPS_PROVIDER)
            if (manager.isProviderEnabledSafe(LocationManager.NETWORK_PROVIDER)) add(LocationManager.NETWORK_PROVIDER)
        }
        if (providers.isEmpty()) {
            sink.onError(UnavailableReason.SERVICES_DISABLED)
            return FixRegistration { }
        }
        val stopped = AtomicBoolean(false)
        // All four callbacks are overridden: before API 30 they are abstract in the framework interface, and the
        // framework calling a missing one would crash with AbstractMethodError on old devices.
        val listener = object : LocationListener {
            override fun onLocationChanged(location: Location) {
                if (!stopped.get()) sink.onFix(AndroidFixMapper.toRawFix(location))
            }
            @Deprecated("Deprecated in API 29")
            override fun onStatusChanged(provider: String?, status: Int, extras: Bundle?) = Unit
            override fun onProviderEnabled(provider: String) = Unit
            override fun onProviderDisabled(provider: String) = Unit
        }
        val thread = HandlerThread("GeoVerify-location").apply { start() }
        val registration = FixRegistration {
            if (stopped.compareAndSet(false, true)) {
                try { manager.removeUpdates(listener) } finally { thread.quitSafely() }
            }
        }
        try {
            providers.forEach { manager.requestLocationUpdates(it, request.intervalMs, 0f, listener, thread.looper) }
        } catch (e: Exception) {
            registration.stop()
            throw e
        }
        return registration
    }

    private fun LocationManager.isProviderEnabledSafe(provider: String): Boolean =
        try { isProviderEnabled(provider) } catch (e: Exception) { false }
}

/** Fused Location first when Google Play services is available, platform LocationManager otherwise or as fallback. */
internal class AndroidFixSourceSelector(
    private val context: Context,
    private val playServices: PlayServicesAvailability,
) : FixSourceSelector {
    override suspend fun sources(): List<FixSource> =
        if (playServices.isAvailable()) listOf(FusedFixSource(context), PlatformFixSource(context))
        else listOf(PlatformFixSource(context))
}
