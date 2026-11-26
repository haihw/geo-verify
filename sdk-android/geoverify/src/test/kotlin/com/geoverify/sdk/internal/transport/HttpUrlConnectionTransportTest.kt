package com.geoverify.sdk.internal.transport

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

/**
 * Exercises the real HttpURLConnection transport against a minimal in-process HTTP/1.1 server on 127.0.0.1
 * (no external network). com.sun.net.httpserver is not on the Android unit-test classpath, hence the tiny server.
 */
class HttpUrlConnectionTransportTest {

    private class Request(val path: String, val headers: Map<String, String>, val body: ByteArray)

    private lateinit var server: ServerSocket
    private val requests = ConcurrentHashMap<String, Request>()
    private val release = CountDownLatch(1)

    @Before
    fun start() {
        server = ServerSocket(0, 50, InetAddress.getLoopbackAddress())
        thread(isDaemon = true, name = "mini-http") {
            while (!server.isClosed) {
                val socket = try { server.accept() } catch (e: IOException) { break }
                thread(isDaemon = true) { handle(socket) }
            }
        }
    }

    @After
    fun stop() {
        release.countDown()
        runCatching { server.close() }
    }

    private fun handle(socket: Socket) = socket.use {
        val input = socket.getInputStream()
        val requestLine = readLine(input) ?: return@use
        val path = requestLine.split(" ").getOrNull(1) ?: return@use
        val headers = LinkedHashMap<String, String>()
        while (true) {
            val line = readLine(input) ?: break
            if (line.isEmpty()) break
            val colon = line.indexOf(':')
            if (colon > 0) headers[line.substring(0, colon).trim().lowercase()] = line.substring(colon + 1).trim()
        }
        val length = headers["content-length"]?.toInt() ?: 0
        val body = ByteArray(length)
        var read = 0
        while (read < length) {
            val n = input.read(body, read, length - read)
            if (n < 0) break
            read += n
        }
        requests[path] = Request(path, headers, body)
        val out = socket.getOutputStream()
        fun respond(status: String, body: String, extra: String = "") {
            val bytes = body.toByteArray()
            out.write("HTTP/1.1 $status\r\nContent-Type: application/json\r\nContent-Length: ${bytes.size}\r\nConnection: close\r\n$extra\r\n".toByteArray())
            out.write(bytes)
            out.flush()
        }
        when (path) {
            "/ok" -> respond("201 Created", """{"ok":true}""")
            "/fail" -> respond("503 Service Unavailable", """{"error":{"code":"unavailable","message":"x"}}""")
            "/redirect" -> respond("302 Found", "", "Location: https://elsewhere.example/steal\r\n")
            "/slow" -> release.await(10, TimeUnit.SECONDS)
            else -> respond("404 Not Found", "")
        }
    }

    private fun readLine(input: InputStream): String? {
        val buffer = ByteArrayOutputStream()
        while (true) {
            val b = input.read()
            if (b < 0) return if (buffer.size() == 0) null else buffer.toString(Charsets.ISO_8859_1.name())
            if (b == '\n'.code) return buffer.toString(Charsets.ISO_8859_1.name()).trimEnd('\r')
            buffer.write(b)
        }
    }

    private fun url(path: String) = "http://127.0.0.1:${server.localPort}$path"
    private val transport = HttpUrlConnectionTransport(Dispatchers.IO, connectTimeoutMs = 2_000, readTimeoutMs = 2_000)

    @Test
    fun postsBodyAndHeaders() = runBlocking {
        val body = """{"challenge_id":"chl_x"}""".toByteArray()
        val headers = mapOf(
            "X-GeoVerify-Client-Key" to "pk_test_1",
            "X-GeoVerify-SDK" to "android/0.1.0",
            "User-Agent" to "GeoVerify-Android/0.1.0",
            "Content-Type" to "application/json",
        )
        val response = transport.execute(HttpRequest(url("/ok"), headers, body))
        assertEquals(201, response.status)
        assertEquals("""{"ok":true}""", String(response.body))
        val received = requests.getValue("/ok")
        assertArrayEquals(body, received.body)
        assertEquals("pk_test_1", received.headers["x-geoverify-client-key"])
        assertEquals("android/0.1.0", received.headers["x-geoverify-sdk"])
        assertEquals("GeoVerify-Android/0.1.0", received.headers["user-agent"])
        assertEquals("application/json", received.headers["content-type"])
    }

    @Test
    fun returnsErrorStatusesWithTheirBody() = runBlocking {
        val response = transport.execute(HttpRequest(url("/fail"), emptyMap(), ByteArray(0)))
        assertEquals(503, response.status)
        assertEquals("unavailable", parseErrorCode(response.body))
    }

    @Test
    fun doesNotFollowRedirects() = runBlocking {
        assertEquals(302, transport.execute(HttpRequest(url("/redirect"), emptyMap(), ByteArray(0))).status)
    }

    @Test
    fun refusesNonLoopbackCleartext() = runBlocking {
        val error = runCatching { transport.execute(HttpRequest("http://example.com/v1/challenges", emptyMap(), ByteArray(0))) }.exceptionOrNull()
        assertTrue(error is IllegalArgumentException)
    }

    @Test
    fun connectionErrorsAreIOExceptions() = runBlocking {
        val port = server.localPort
        server.close()
        val error = runCatching { transport.execute(HttpRequest("http://127.0.0.1:$port/ok", emptyMap(), ByteArray(0))) }.exceptionOrNull()
        assertTrue("got $error", error is IOException)
    }

    @Test
    fun cancellationAbortsABlockedRequest() = runBlocking {
        val call = async(Dispatchers.Default) { transport.execute(HttpRequest(url("/slow"), emptyMap(), ByteArray(0))) }
        Thread.sleep(200)
        val cancelledAt = System.nanoTime()
        call.cancel()
        withTimeout(1_500) { runCatching { call.await() } }
        assertTrue(call.isCancelled)
        assertTrue((System.nanoTime() - cancelledAt) / 1_000_000 < 1_500)
    }
}
