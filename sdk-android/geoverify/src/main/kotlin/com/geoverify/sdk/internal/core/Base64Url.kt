package com.geoverify.sdk.internal.core

/**
 * base64url (RFC 4648 §5). The SDK writes it without padding and accepts padded input (protocol conventions).
 *
 * Implemented here because java.util.Base64 needs API 26 (minSdk is 24) and android.util.Base64 is not usable
 * in local JVM tests.
 */
internal object Base64Url {
    private const val ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    private val DECODE = IntArray(128) { -1 }.also { table ->
        ALPHABET.forEachIndexed { i, c -> table[c.code] = i }
    }

    fun encode(bytes: ByteArray): String {
        val out = StringBuilder((bytes.size * 4 + 2) / 3)
        var i = 0
        while (i + 3 <= bytes.size) {
            val n = (bytes[i].toInt() and 0xff shl 16) or (bytes[i + 1].toInt() and 0xff shl 8) or (bytes[i + 2].toInt() and 0xff)
            out.append(ALPHABET[n ushr 18 and 63]).append(ALPHABET[n ushr 12 and 63])
                .append(ALPHABET[n ushr 6 and 63]).append(ALPHABET[n and 63])
            i += 3
        }
        when (bytes.size - i) {
            1 -> {
                val n = bytes[i].toInt() and 0xff shl 16
                out.append(ALPHABET[n ushr 18 and 63]).append(ALPHABET[n ushr 12 and 63])
            }
            2 -> {
                val n = (bytes[i].toInt() and 0xff shl 16) or (bytes[i + 1].toInt() and 0xff shl 8)
                out.append(ALPHABET[n ushr 18 and 63]).append(ALPHABET[n ushr 12 and 63]).append(ALPHABET[n ushr 6 and 63])
            }
        }
        return out.toString()
    }

    /** @throws IllegalArgumentException if [text] is not valid base64url (padded or unpadded). */
    fun decode(text: String): ByteArray {
        val unpadded = text.trimEnd('=')
        require(text.length - unpadded.length <= 2) { "Too much padding" }
        if (text.length != unpadded.length) require(text.length % 4 == 0) { "Padded input must be a multiple of 4" }
        require(unpadded.length % 4 != 1) { "Invalid base64url length" }
        val out = ByteArray(unpadded.length * 3 / 4)
        var buffer = 0
        var bits = 0
        var o = 0
        for (c in unpadded) {
            val v = if (c.code < 128) DECODE[c.code] else -1
            require(v >= 0) { "Invalid base64url character" }
            buffer = (buffer shl 6) or v
            bits += 6
            if (bits >= 8) {
                bits -= 8
                out[o++] = (buffer ushr bits and 0xff).toByte()
            }
        }
        return out
    }
}
