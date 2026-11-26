package com.geoverify.sdk.internal.core

import com.geoverify.sdk.Cancellable
import com.geoverify.sdk.GeoVerifyConfiguration
import com.geoverify.sdk.VerificationOptions
import com.geoverify.sdk.VerificationReason
import com.geoverify.sdk.VerificationResult
import com.geoverify.sdk.internal.configuration.ConfigurationValidator
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch
import java.util.concurrent.Executor
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.coroutines.cancellation.CancellationException

/** The SDK state created by one `GeoVerify.initialize` call: validated configuration plus its dependencies. */
internal class SdkRuntime(configuration: GeoVerifyConfiguration, private val deps: Dependencies) {

    private val orchestrator: VerificationOrchestrator? =
        ConfigurationValidator.validate(configuration)?.let { VerificationOrchestrator(it, deps) }

    val isConfigurationValid: Boolean get() = orchestrator != null

    /** Background warm-up: install ID, device info and (if configured) the Play Integrity token provider. */
    fun start() {
        if (orchestrator == null) return
        deps.backgroundScope.launch {
            catchingFailures({ }) { deps.installIdStore.installId(); Unit }
            catchingFailures({ }) { deps.deviceInfo.snapshot(); Unit }
            catchingFailures({ }) { deps.attestation.warmUp() }
        }
    }

    suspend fun verify(options: VerificationOptions): VerificationResult {
        val flow = orchestrator ?: return ResultMapper.local(VerificationReason.CONFIGURATION_INVALID)
        return catchingFailures({ ResultMapper.local(VerificationReason.INTERNAL_ERROR) }) { flow.verify(options) }
    }

    fun verify(options: VerificationOptions, callback: (VerificationResult) -> Unit): Cancellable =
        CallbackBridge.launch(deps.backgroundScope, deps.mainExecutor, { verify(options) }, callback)
}

/** Adapts the suspend API to the callback API: exactly one delivery, on [Executor] (the main thread). */
internal object CallbackBridge {

    fun launch(
        scope: CoroutineScope,
        mainExecutor: Executor,
        block: suspend () -> VerificationResult,
        callback: (VerificationResult) -> Unit,
    ): Cancellable {
        val delivered = AtomicBoolean(false)
        val deliver: (VerificationResult) -> Unit = { result ->
            if (delivered.compareAndSet(false, true)) mainExecutor.execute { callback(result) }
        }
        val job = scope.launch {
            val result = try {
                block()
            } catch (e: CancellationException) {
                ResultMapper.local(VerificationReason.CANCELLED)
            } catch (e: Exception) {
                ResultMapper.local(VerificationReason.INTERNAL_ERROR)
            }
            deliver(result)
        }
        return Cancellable {
            job.cancel()
            deliver(ResultMapper.local(VerificationReason.CANCELLED))
        }
    }
}
