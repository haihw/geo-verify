package com.geoverify.sdk.internal.core.json

/** Compact JSON writer (RFC 8259). Non-ASCII characters are written as-is and encoded as UTF-8 by the caller. */
internal object JsonWriter {

    private const val HEX = "0123456789abcdef"
    private const val LINE_SEPARATOR = 0x2028
    private const val PARAGRAPH_SEPARATOR = 0x2029

    fun write(value: JsonValue, out: StringBuilder) {
        when (value) {
            JsonNull -> out.append("null")
            is JsonBool -> out.append(if (value.value) "true" else "false")
            is JsonNumber -> out.append(value.raw)
            is JsonString -> writeString(value.value, out)
            is JsonArray -> {
                out.append('[')
                value.items.forEachIndexed { index, item ->
                    if (index > 0) out.append(',')
                    write(item, out)
                }
                out.append(']')
            }
            is JsonObject -> {
                out.append('{')
                var first = true
                for ((key, member) in value.members) {
                    if (!first) out.append(',')
                    first = false
                    writeString(key, out)
                    out.append(':')
                    write(member, out)
                }
                out.append('}')
            }
        }
    }

    private fun writeString(s: String, out: StringBuilder) {
        out.append('"')
        for (c in s) {
            val code = c.code
            when {
                c == '"' -> out.append("\\\"")
                c == '\\' -> out.append("\\\\")
                c == '\n' -> out.append("\\n")
                c == '\r' -> out.append("\\r")
                c == '\t' -> out.append("\\t")
                code < 0x20 -> appendUnicodeEscape(code, out)
                // U+2028/U+2029 are valid JSON but break some JavaScript consumers; escaping them is harmless.
                code == LINE_SEPARATOR || code == PARAGRAPH_SEPARATOR -> appendUnicodeEscape(code, out)
                else -> out.append(c)
            }
        }
        out.append('"')
    }

    private fun appendUnicodeEscape(code: Int, out: StringBuilder) {
        out.append("\\u")
        for (shift in intArrayOf(12, 8, 4, 0)) out.append(HEX[(code shr shift) and 0xf])
    }
}
