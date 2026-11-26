package com.geoverify.sdk.internal.core.json

/** Thrown when input is not valid JSON. */
internal class JsonParseException(message: String) : Exception(message)

/**
 * Strict recursive-descent JSON parser (RFC 8259) for backend responses and test fixtures.
 *
 * Input from the network is untrusted, so nesting depth is bounded and the transport bounds the size.
 * Duplicate keys keep the last value.
 */
internal class JsonReader private constructor(private val s: String) {
    private var pos = 0

    companion object {
        const val MAX_DEPTH: Int = 64

        fun parse(text: String): JsonValue {
            val reader = JsonReader(text)
            reader.skipWhitespace()
            val value = reader.readValue(0)
            reader.skipWhitespace()
            if (reader.pos != text.length) throw JsonParseException("Trailing characters at ${reader.pos}")
            return value
        }

        fun parse(bytes: ByteArray): JsonValue = parse(String(bytes, Charsets.UTF_8))
    }

    private fun readValue(depth: Int): JsonValue {
        if (depth > MAX_DEPTH) throw JsonParseException("Nesting deeper than $MAX_DEPTH")
        if (pos >= s.length) throw JsonParseException("Unexpected end of input")
        return when (val c = s[pos]) {
            '{' -> readObject(depth)
            '[' -> readArray(depth)
            '"' -> JsonString(readString())
            't' -> literal("true", JsonBool(true))
            'f' -> literal("false", JsonBool(false))
            'n' -> literal("null", JsonNull)
            else -> if (c == '-' || c in '0'..'9') readNumber() else throw JsonParseException("Unexpected '$c' at $pos")
        }
    }

    private fun readObject(depth: Int): JsonObject {
        pos++ // {
        val members = LinkedHashMap<String, JsonValue>()
        skipWhitespace()
        if (peek() == '}') { pos++; return JsonObject(members) }
        while (true) {
            skipWhitespace()
            if (peek() != '"') throw JsonParseException("Expected a key at $pos")
            val key = readString()
            skipWhitespace()
            expect(':')
            skipWhitespace()
            members[key] = readValue(depth + 1)
            skipWhitespace()
            when (peek()) {
                ',' -> pos++
                '}' -> { pos++; return JsonObject(members) }
                else -> throw JsonParseException("Expected ',' or '}' at $pos")
            }
        }
    }

    private fun readArray(depth: Int): JsonArray {
        pos++ // [
        val items = ArrayList<JsonValue>()
        skipWhitespace()
        if (peek() == ']') { pos++; return JsonArray(items) }
        while (true) {
            skipWhitespace()
            items += readValue(depth + 1)
            skipWhitespace()
            when (peek()) {
                ',' -> pos++
                ']' -> { pos++; return JsonArray(items) }
                else -> throw JsonParseException("Expected ',' or ']' at $pos")
            }
        }
    }

    private fun readString(): String {
        pos++ // opening quote
        val sb = StringBuilder()
        while (true) {
            if (pos >= s.length) throw JsonParseException("Unterminated string")
            val c = s[pos++]
            when {
                c == '"' -> return sb.toString()
                c == '\\' -> {
                    if (pos >= s.length) throw JsonParseException("Unterminated escape")
                    when (val e = s[pos++]) {
                        '"' -> sb.append('"')
                        '\\' -> sb.append('\\')
                        '/' -> sb.append('/')
                        'b' -> sb.append('\b')
                        'f' -> sb.append('\u000C')
                        'n' -> sb.append('\n')
                        'r' -> sb.append('\r')
                        't' -> sb.append('\t')
                        'u' -> sb.append(readHex4())
                        else -> throw JsonParseException("Invalid escape '\\$e'")
                    }
                }
                c.code < 0x20 -> throw JsonParseException("Unescaped control character in string")
                else -> sb.append(c)
            }
        }
    }

    private fun readHex4(): Char {
        if (pos + 4 > s.length) throw JsonParseException("Truncated \\u escape")
        var v = 0
        repeat(4) {
            val d = Character.digit(s[pos++], 16)
            if (d < 0) throw JsonParseException("Invalid \\u escape")
            v = v * 16 + d
        }
        return v.toChar() // surrogate pairs arrive as two escapes and recombine in the UTF-16 string
    }

    private fun readNumber(): JsonNumber {
        val start = pos
        if (peek() == '-') pos++
        when {
            peek() == '0' -> pos++
            peek() in '1'..'9' -> while (peek() in '0'..'9') pos++
            else -> throw JsonParseException("Invalid number at $start")
        }
        if (peek() == '.') {
            pos++
            if (peek() !in '0'..'9') throw JsonParseException("Invalid fraction at $start")
            while (peek() in '0'..'9') pos++
        }
        if (peek() == 'e' || peek() == 'E') {
            pos++
            if (peek() == '+' || peek() == '-') pos++
            if (peek() !in '0'..'9') throw JsonParseException("Invalid exponent at $start")
            while (peek() in '0'..'9') pos++
        }
        return JsonNumber.fromValidatedText(s.substring(start, pos))
    }

    private fun literal(word: String, value: JsonValue): JsonValue {
        if (!s.startsWith(word, pos)) throw JsonParseException("Invalid literal at $pos")
        pos += word.length
        return value
    }

    private fun expect(c: Char) {
        if (peek() != c) throw JsonParseException("Expected '$c' at $pos")
        pos++
    }

    private fun peek(): Char = if (pos < s.length) s[pos] else '\u0000'

    private fun skipWhitespace() {
        while (pos < s.length) {
            when (s[pos]) {
                ' ', '\t', '\n', '\r' -> pos++
                else -> return
            }
        }
    }
}
