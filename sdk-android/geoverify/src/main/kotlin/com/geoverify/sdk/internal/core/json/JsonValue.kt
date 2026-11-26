package com.geoverify.sdk.internal.core.json

/**
 * Minimal JSON tree used for the wire protocol. The SDK has its own reader and writer so it does not depend on
 * org.json (whose Android stubs throw in local unit tests) or on a third-party library.
 *
 * Objects keep insertion order, so the writer emits keys in the order the SDK builds them.
 */
internal sealed class JsonValue {

    fun asObject(): JsonObject? = this as? JsonObject
    fun asArray(): JsonArray? = this as? JsonArray
    fun asString(): String? = (this as? JsonString)?.value
    fun asBoolean(): Boolean? = (this as? JsonBool)?.value
    fun asDouble(): Double? = (this as? JsonNumber)?.toDouble()
    fun asLong(): Long? = (this as? JsonNumber)?.toLongOrNull()
    val isNull: Boolean get() = this === JsonNull

    /** Serialises this value as compact JSON (no insignificant whitespace). */
    fun toJsonString(): String = StringBuilder().also { JsonWriter.write(this, it) }.toString()

    /** Serialises this value as compact UTF-8 JSON bytes. */
    fun toJsonBytes(): ByteArray = toJsonString().toByteArray(Charsets.UTF_8)
}

internal object JsonNull : JsonValue() {
    override fun toString(): String = "null"
}

internal data class JsonBool(val value: Boolean) : JsonValue()

internal data class JsonString(val value: String) : JsonValue()

/**
 * A JSON number kept in its textual form so integers round-trip exactly. Values created by the SDK are
 * always finite; see [JsonNumber.of].
 */
internal class JsonNumber private constructor(val raw: String) : JsonValue() {

    fun toDouble(): Double = raw.toDouble()

    /** The value as a Long when the text is an integer (or an integral decimal) within Long range. */
    fun toLongOrNull(): Long? {
        raw.toLongOrNull()?.let { return it }
        val d = raw.toDoubleOrNull() ?: return null
        if (d.isNaN() || d.isInfinite() || d != Math.floor(d)) return null
        if (d < Long.MIN_VALUE.toDouble() || d > Long.MAX_VALUE.toDouble()) return null
        return d.toLong()
    }

    override fun equals(other: Any?): Boolean = other is JsonNumber && other.toDouble() == toDouble()
    override fun hashCode(): Int = toDouble().hashCode()
    override fun toString(): String = raw

    companion object {
        fun of(value: Long): JsonNumber = JsonNumber(value.toString())
        fun of(value: Int): JsonNumber = JsonNumber(value.toString())

        /** Returns null for NaN and infinities, which JSON cannot represent. */
        fun of(value: Double): JsonNumber? =
            if (value.isNaN() || value.isInfinite()) null else JsonNumber(value.toString())

        /** For the parser: [raw] has already been validated against the JSON number grammar. */
        fun fromValidatedText(raw: String): JsonNumber = JsonNumber(raw)
    }
}

internal data class JsonArray(val items: List<JsonValue>) : JsonValue()

internal data class JsonObject(val members: Map<String, JsonValue>) : JsonValue() {
    operator fun get(key: String): JsonValue? = members[key]
    fun string(key: String): String? = members[key]?.asString()
    fun obj(key: String): JsonObject? = members[key]?.asObject()
    fun array(key: String): JsonArray? = members[key]?.asArray()
    fun double(key: String): Double? = members[key]?.asDouble()
    fun long(key: String): Long? = members[key]?.asLong()
    fun boolean(key: String): Boolean? = members[key]?.asBoolean()
}

/** Small builder so the serialisers read like the documents they produce. */
internal class JsonObjectBuilder {
    private val members = LinkedHashMap<String, JsonValue>()

    fun put(key: String, value: JsonValue?) { members[key] = value ?: JsonNull }
    fun put(key: String, value: String?) { members[key] = value?.let(::JsonString) ?: JsonNull }
    fun put(key: String, value: Long?) { members[key] = value?.let { JsonNumber.of(it) } ?: JsonNull }
    fun put(key: String, value: Int?) { members[key] = value?.let { JsonNumber.of(it) } ?: JsonNull }
    fun put(key: String, value: Double?) { members[key] = value?.let { JsonNumber.of(it) } ?: JsonNull }
    fun put(key: String, value: Boolean?) { members[key] = value?.let(::JsonBool) ?: JsonNull }
    fun putStrings(key: String, values: List<String>) { members[key] = JsonArray(values.map(::JsonString)) }

    fun build(): JsonObject = JsonObject(LinkedHashMap(members))
}

internal inline fun jsonObject(block: JsonObjectBuilder.() -> Unit): JsonObject =
    JsonObjectBuilder().apply(block).build()
