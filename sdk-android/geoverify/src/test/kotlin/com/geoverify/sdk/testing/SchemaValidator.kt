package com.geoverify.sdk.testing

import com.geoverify.sdk.internal.core.json.JsonArray
import com.geoverify.sdk.internal.core.json.JsonBool
import com.geoverify.sdk.internal.core.json.JsonNull
import com.geoverify.sdk.internal.core.json.JsonNumber
import com.geoverify.sdk.internal.core.json.JsonObject
import com.geoverify.sdk.internal.core.json.JsonString
import com.geoverify.sdk.internal.core.json.JsonValue

/**
 * Just enough JSON Schema (2020-12) to check SDK output against `schema/evidence-v1.schema.json`: the keywords
 * that schema uses (`$ref` to local `$defs`, type, enum, const, pattern, min/max length, minimum/maximum and their
 * exclusive forms, min/max items, items, required, properties, if/then). Unknown keywords are ignored.
 */
internal class SchemaValidator(private val root: JsonObject) {

    /** Errors for [value] against the root schema, or for [defName] under `$defs`; empty when valid. */
    fun validate(value: JsonValue, defName: String? = null): List<String> {
        val schema = if (defName == null) root else resolve("#/\$defs/$defName")
        return ArrayList<String>().also { check(schema, value, "$", it) }
    }

    private fun resolve(ref: String): JsonObject {
        require(ref.startsWith("#/")) { "Only local refs are supported: $ref" }
        var node: JsonValue = root
        for (part in ref.removePrefix("#/").split('/')) node = (node as JsonObject)[part] ?: error("Unresolvable $ref")
        return node as JsonObject
    }

    private fun check(schema: JsonObject, value: JsonValue, path: String, errors: MutableList<String>) {
        schema.string("\$ref")?.let { check(resolve(it), value, path, errors) }
        schema["type"]?.let { type ->
            val types = type.asArray()?.items?.map { it.asString()!! } ?: listOf(type.asString()!!)
            if (types.none { matchesType(it, value) }) errors += "$path: expected $types, got ${value.toJsonString()}"
        }
        schema.array("enum")?.let { if (value !in it.items) errors += "$path: ${value.toJsonString()} not in ${it.toJsonString()}" }
        schema["const"]?.let { if (it != value) errors += "$path: ${value.toJsonString()} != ${it.toJsonString()}" }
        when (value) {
            is JsonString -> {
                schema.string("pattern")?.let { if (!Regex(it).containsMatchIn(value.value)) errors += "$path: \"${value.value}\" !~ $it" }
                schema.long("minLength")?.let { if (value.value.codePointCount(0, value.value.length) < it) errors += "$path: shorter than $it" }
                schema.long("maxLength")?.let { if (value.value.codePointCount(0, value.value.length) > it) errors += "$path: longer than $it" }
            }
            is JsonNumber -> {
                val n = value.toDouble()
                schema.double("minimum")?.let { if (n < it) errors += "$path: $n < minimum $it" }
                schema.double("maximum")?.let { if (n > it) errors += "$path: $n > maximum $it" }
                schema.double("exclusiveMinimum")?.let { if (n <= it) errors += "$path: $n <= exclusiveMinimum $it" }
                schema.double("exclusiveMaximum")?.let { if (n >= it) errors += "$path: $n >= exclusiveMaximum $it" }
            }
            is JsonArray -> {
                schema.long("minItems")?.let { if (value.items.size < it) errors += "$path: fewer than $it items" }
                schema.long("maxItems")?.let { if (value.items.size > it) errors += "$path: more than $it items" }
                schema.obj("items")?.let { items -> value.items.forEachIndexed { i, item -> check(items, item, "$path[$i]", errors) } }
            }
            is JsonObject -> {
                schema.array("required")?.items?.forEach { key ->
                    if (!value.members.containsKey(key.asString())) errors += "$path: missing ${key.asString()}"
                }
                schema.obj("properties")?.members?.forEach { (key, sub) ->
                    value[key]?.let { check(sub as JsonObject, it, "$path.$key", errors) }
                }
            }
            else -> Unit
        }
        schema.obj("if")?.let { condition ->
            val matches = ArrayList<String>().also { check(condition, value, path, it) }.isEmpty()
            if (matches) schema.obj("then")?.let { check(it, value, path, errors) }
        }
    }

    private fun matchesType(type: String, value: JsonValue): Boolean = when (type) {
        "null" -> value === JsonNull
        "boolean" -> value is JsonBool
        "string" -> value is JsonString
        "number" -> value is JsonNumber
        "integer" -> value is JsonNumber && value.toLongOrNull() != null
        "object" -> value is JsonObject
        "array" -> value is JsonArray
        else -> error("Unsupported type $type")
    }
}
