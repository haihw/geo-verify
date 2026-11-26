package com.geoverify.sdk.internal.transport

import com.geoverify.sdk.internal.configuration.ConfigurationValidator
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.asExecutor
import kotlinx.coroutines.suspendCancellableCoroutine
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.atomic.AtomicReference
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

internal class HttpRequest(
    val url: String,
    val headers: Map<String, String>,
    val body: ByteArray,
) {
    val method: String get() = "POST"
}

internal class HttpResponse(
    val status: Int,
    val body: ByteArray,
)

/** Thrown when a response body exceeds [HttpUrlConnectionTransport.MAX_RESPONSE_BYTES]. Not retried. */
internal class ResponseTooLargeException : Exception("Response too large")

/**
 * Minimal HTTP client seam. Implementations throw [IOException] for connection errors and timeouts, return any
 * HTTP status as an [HttpResponse], and abort promptly when the calling coroutine is cancelled.
 */
internal fun interface HttpTransport {
    suspend fun execute(request: HttpRequest): HttpResponse
}

/**
 * [HttpTransport] over [HttpURLConnection], run on the IO dispatcher.
 *
 * - Only `https` URLs, or `http` to a loopback host (protocol §10), are requested; redirects are never followed,
 *   so a redirect cannot downgrade the connection or leak the client key to another host.
 * - TLS uses the platform trust store; no custom trust managers.
 * - Cancellation disconnects the connection (via `invokeOnCancellation`), which aborts a blocked read.
 */
internal class HttpUrlConnectionTransport(
    private val ioDispatcher: CoroutineDispatcher,
    private val connectTimeoutMs: Int = 10_000,
    private val readTimeoutMs: Int = 10_000,
) : HttpTransport {

    companion object {
        const val MAX_RESPONSE_BYTES: Int = 256 * 1024
    }

    override suspend fun execute(request: HttpRequest): HttpResponse {
        if (!ConfigurationValidator.isAllowedRequestUrl(request.url)) throw IllegalArgumentException("Refusing non-HTTPS URL")
        return suspendCancellableCoroutine { continuation ->
            val connectionRef = AtomicReference<HttpURLConnection?>()
            continuation.invokeOnCancellation { connectionRef.get()?.disconnect() }
            ioDispatcher.asExecutor().execute {
                var connection: HttpURLConnection? = null
                try {
                    connection = (URL(request.url).openConnection() as HttpURLConnection)
                    connectionRef.set(connection)
                    if (!continuation.isActive) return@execute
                    val response = perform(connection, request)
                    continuation.resume(response)
                } catch (e: Throwable) {
                    if (continuation.isActive) continuation.resumeWithException(e)
                } finally {
                    connection?.disconnect()
                }
            }
        }
    }

    private fun perform(connection: HttpURLConnection, request: HttpRequest): HttpResponse {
        connection.requestMethod = request.method
        connection.instanceFollowRedirects = false
        connection.useCaches = false
        connection.doInput = true
        connection.doOutput = true
        connection.connectTimeout = connectTimeoutMs
        connection.readTimeout = readTimeoutMs
        request.headers.forEach { (name, value) -> connection.setRequestProperty(name, value) }
        connection.setFixedLengthStreamingMode(request.body.size)
        connection.outputStream.use { it.write(request.body) }
        val status = connection.responseCode
        val stream = if (status >= 400) connection.errorStream else connection.inputStream
        val body = stream?.use { readBounded(it) } ?: ByteArray(0)
        return HttpResponse(status, body)
    }

    private fun readBounded(input: InputStream): ByteArray {
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(8 * 1024)
        while (true) {
            val n = input.read(buffer)
            if (n < 0) break
            if (out.size() + n > MAX_RESPONSE_BYTES) throw ResponseTooLargeException()
            out.write(buffer, 0, n)
        }
        return out.toByteArray()
    }
}
