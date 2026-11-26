package com.geoverify.sdk.internal.integrity

import android.annotation.SuppressLint
import android.os.Build
import android.os.Debug
import java.io.File

/**
 * Real probes. All are best-effort and read-only: no process is started, no network is used and no package
 * list is queried (that would need QUERY_ALL_PACKAGES).
 */
internal class AndroidIntegrityProbes : IntegrityProbes {

    override fun fileExists(path: String): Boolean = try { File(path).exists() } catch (e: SecurityException) { false }

    @SuppressLint("PrivateApi")
    override fun systemProperty(name: String): String? = try {
        // android.os.SystemProperties is hidden but readable through reflection for ro.* properties.
        val clazz = Class.forName("android.os.SystemProperties")
        val get = clazz.getMethod("get", String::class.java)
        (get.invoke(null, name) as? String)?.takeIf { it.isNotEmpty() }
    } catch (e: Exception) {
        null
    } catch (e: LinkageError) {
        null
    }

    override fun buildFields(): BuildFields = BuildFields(
        fingerprint = Build.FINGERPRINT,
        model = Build.MODEL,
        manufacturer = Build.MANUFACTURER,
        brand = Build.BRAND,
        device = Build.DEVICE,
        product = Build.PRODUCT,
        hardware = Build.HARDWARE,
        board = Build.BOARD,
        tags = Build.TAGS,
    )

    override fun scanFile(path: String, needles: Collection<String>): Set<String> {
        val remaining = needles.map { it.lowercase() }.toMutableSet()
        val found = HashSet<String>()
        try {
            File(path).bufferedReader().useLines { lines ->
                for (line in lines) {
                    val lower = line.lowercase()
                    val iterator = remaining.iterator()
                    while (iterator.hasNext()) {
                        val needle = iterator.next()
                        if (lower.contains(needle)) { found += needle; iterator.remove() }
                    }
                    if (remaining.isEmpty()) break
                }
            }
        } catch (e: Exception) {
            // Unreadable (SELinux, missing): no finding.
        }
        return found
    }

    override fun isClassLoadable(name: String): Boolean {
        val loaders = listOfNotNull(ClassLoader.getSystemClassLoader(), AndroidIntegrityProbes::class.java.classLoader)
        return loaders.any { loader ->
            try {
                Class.forName(name, false, loader)
                true
            } catch (e: ClassNotFoundException) {
                false
            } catch (e: LinkageError) {
                false
            }
        }
    }

    override fun isDebuggerAttached(): Boolean = Debug.isDebuggerConnected() || Debug.waitingForDebugger()
}
