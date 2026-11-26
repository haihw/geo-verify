package com.geoverify.sdk.internal.core

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.File
import java.util.UUID

/** The per-install random identifier (protocol §4 `install_id`). Not a hardware identifier. */
internal fun interface InstallIdStore {
    suspend fun installId(): String
}

/**
 * Keeps a random UUID in `<noBackupFilesDir>/geoverify/install_id`: excluded from backups and device transfer, so
 * a restored or cloned install gets a new ID, and removed when the app is uninstalled or its data cleared.
 *
 * The file is read on the IO dispatcher, once per process. If storage fails, a random ID is used for the rest of
 * the process rather than failing verification.
 */
internal class FileInstallIdStore(
    private val directory: () -> File,
    private val ioDispatcher: CoroutineDispatcher,
    private val newId: () -> String = { UUID.randomUUID().toString() },
) : InstallIdStore {

    companion object {
        const val FILE_NAME: String = "install_id"
        private val UUID_PATTERN = Regex("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

        fun isValid(id: String): Boolean = UUID_PATTERN.matches(id)
    }

    private val mutex = Mutex()

    @Volatile private var cached: String? = null

    override suspend fun installId(): String {
        cached?.let { return it }
        return mutex.withLock {
            cached ?: withContext(ioDispatcher) { loadOrCreate() }.also { cached = it }
        }
    }

    private fun loadOrCreate(): String {
        val file = try { File(directory(), FILE_NAME) } catch (e: Exception) { return newId().lowercase() }
        try {
            if (file.isFile) {
                val existing = file.readText(Charsets.UTF_8).trim().lowercase()
                if (isValid(existing)) return existing
            }
        } catch (e: Exception) {
            // Unreadable: replace it below.
        }
        val id = newId().lowercase()
        try {
            file.parentFile?.mkdirs()
            val tmp = File(file.parentFile, "$FILE_NAME.tmp")
            tmp.writeText(id, Charsets.UTF_8)
            if (!tmp.renameTo(file)) {
                file.delete()
                if (!tmp.renameTo(file)) tmp.delete()
            }
        } catch (e: Exception) {
            // Keep the in-memory ID for this process.
        }
        return id
    }
}
