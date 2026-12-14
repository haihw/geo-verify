package com.geoverify.sdk.internal.core

import android.content.Context
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import com.geoverify.sdk.GeoVerifyConfiguration
import com.geoverify.sdk.internal.attestation.PlayIntegrityAttestor
import com.geoverify.sdk.internal.attestation.PlayStandardIntegrityClient
import com.geoverify.sdk.internal.integrity.AndroidIntegrityProbes
import com.geoverify.sdk.internal.integrity.DefaultIntegrityCollector
import com.geoverify.sdk.internal.integrity.IntegrityDetector
import com.geoverify.sdk.internal.location.AndroidFixSourceSelector
import com.geoverify.sdk.internal.location.AndroidLocationAccess
import com.geoverify.sdk.internal.location.GatheringLocationCollector
import com.geoverify.sdk.internal.network.AndroidNetworkProbe
import com.geoverify.sdk.internal.network.AndroidRadioProbe
import com.geoverify.sdk.internal.network.DefaultNetworkCollector
import com.geoverify.sdk.internal.network.DefaultRadioCollector
import com.geoverify.sdk.internal.sensor.AndroidMotionSensorSource
import com.geoverify.sdk.internal.sensor.SamplingMotionCollector
import com.geoverify.sdk.internal.transport.Backoff
import com.geoverify.sdk.internal.transport.HttpUrlConnectionTransport
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import java.io.File
import java.util.concurrent.Executor

internal object AndroidClock : Clock {
    override fun wallMillis(): Long = System.currentTimeMillis()
    override fun elapsedRealtimeNanos(): Long = SystemClock.elapsedRealtimeNanos()
}

/** Posts to the main looper. */
internal object AndroidMainExecutor : Executor {
    private val handler by lazy { Handler(Looper.getMainLooper()) }
    override fun execute(command: Runnable) {
        handler.post(command)
    }
}

/**
 * Production wiring. Creating it does no I/O (no file, package-manager or Play services calls); everything
 * that touches storage or IPC runs later on the IO dispatcher.
 */
internal object AndroidDependencies {

    /** Process-wide scope for warm-up and callback-API verifications. Never cancelled. */
    val processScope: CoroutineScope by lazy { CoroutineScope(SupervisorJob() + Dispatchers.Default) }

    fun create(context: Context, configuration: GeoVerifyConfiguration): Dependencies {
        val io = Dispatchers.IO
        val playServices = AndroidPlayServicesAvailability(context, io)
        val locationAccess = AndroidLocationAccess(context)
        return Dependencies(
            clock = AndroidClock,
            locationAccess = locationAccess,
            locationCollector = GatheringLocationCollector(AndroidFixSourceSelector(context, playServices), AndroidClock),
            integrityCollector = DefaultIntegrityCollector(IntegrityDetector(AndroidIntegrityProbes()), io),
            networkCollector = DefaultNetworkCollector(AndroidNetworkProbe(context), io),
            motionCollector = SamplingMotionCollector(AndroidMotionSensorSource(context)),
            radioCollector = DefaultRadioCollector(AndroidRadioProbe(context), locationAccess, AndroidClock, io),
            attestation = PlayIntegrityAttestor(
                cloudProjectNumber = configuration.playIntegrityCloudProjectNumber,
                playServices = playServices,
                client = PlayStandardIntegrityClient(context),
            ),
            transport = HttpUrlConnectionTransport(io),
            installIdStore = FileInstallIdStore({ File(context.noBackupFilesDir, "geoverify") }, io),
            deviceInfo = AndroidDeviceInfoProvider(context, io),
            workDispatcher = Dispatchers.Default,
            mainExecutor = AndroidMainExecutor,
            backgroundScope = processScope,
            backoff = Backoff { delay(it) },
        )
    }
}
