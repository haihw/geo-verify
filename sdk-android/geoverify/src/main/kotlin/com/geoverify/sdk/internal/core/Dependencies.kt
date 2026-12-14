package com.geoverify.sdk.internal.core

import com.geoverify.sdk.internal.attestation.AttestationProvider
import com.geoverify.sdk.internal.integrity.IntegrityCollector
import com.geoverify.sdk.internal.location.LocationAccess
import com.geoverify.sdk.internal.location.LocationCollector
import com.geoverify.sdk.internal.network.NetworkCollector
import com.geoverify.sdk.internal.network.RadioCollector
import com.geoverify.sdk.internal.sensor.MotionCollector
import com.geoverify.sdk.internal.transport.Backoff
import com.geoverify.sdk.internal.transport.HttpTransport
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import java.util.concurrent.Executor

/**
 * Everything the orchestrator talks to. Production wiring lives in `AndroidDependencies`; tests pass fakes, so
 * the whole flow runs on the JVM without a device or network.
 */
internal class Dependencies(
    val clock: Clock,
    val locationAccess: LocationAccess,
    val locationCollector: LocationCollector,
    val integrityCollector: IntegrityCollector,
    val networkCollector: NetworkCollector,
    val motionCollector: MotionCollector,
    val radioCollector: RadioCollector,
    val attestation: AttestationProvider,
    val transport: HttpTransport,
    val installIdStore: InstallIdStore,
    val deviceInfo: DeviceInfoProvider,
    /** Where the flow's own (CPU-light) work runs; never the main thread. */
    val workDispatcher: CoroutineDispatcher,
    /** Delivers callback-API results; the Android main thread in production. */
    val mainExecutor: Executor,
    /** Long-lived scope for warm-up and callback-API verifications. */
    val backgroundScope: CoroutineScope,
    val backoff: Backoff,
)
