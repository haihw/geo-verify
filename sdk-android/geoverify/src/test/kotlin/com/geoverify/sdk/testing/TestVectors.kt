package com.geoverify.sdk.testing

import com.geoverify.sdk.internal.core.json.JsonObject
import com.geoverify.sdk.internal.core.json.JsonReader
import java.io.File

/** Loads the shared fixtures from the repository's `test-vectors/` directory (path set by Gradle). */
object TestVectors {
    val dir: File by lazy {
        System.getProperty("geoverify.testVectorsDir")?.let(::File)?.takeIf { it.isDirectory }
            ?: generateSequence(File(System.getProperty("user.dir") ?: ".").absoluteFile) { it.parentFile }
                .map { File(it, "test-vectors") }
                .firstOrNull { it.isDirectory }
            ?: error("test-vectors directory not found; set -Dgeoverify.testVectorsDir")
    }

    fun file(relative: String): File = File(dir, relative).also { require(it.isFile) { "Missing vector $it" } }

    internal fun json(relative: String): JsonObject =
        JsonReader.parse(file(relative).readBytes()).asObject() ?: error("$relative is not a JSON object")

    /** `schema/evidence-v1.schema.json` (path set by Gradle; else next to `test-vectors/`). */
    internal val evidenceSchema: SchemaValidator by lazy {
        val file = System.getProperty("geoverify.evidenceSchema")?.let(::File)?.takeIf { it.isFile }
            ?: File(dir.parentFile, "schema/evidence-v1.schema.json").also { require(it.isFile) { "Missing schema $it" } }
        SchemaValidator(JsonReader.parse(file.readBytes()).asObject() ?: error("$file is not a JSON object"))
    }
}
