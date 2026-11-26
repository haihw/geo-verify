package com.geoverify.sdk.internal.integrity

/** Build properties relevant to emulator detection (`android.os.Build`). */
internal data class BuildFields(
    val fingerprint: String?,
    val model: String?,
    val manufacturer: String?,
    val brand: String?,
    val device: String?,
    val product: String?,
    val hardware: String?,
    val board: String?,
    val tags: String?,
)

/**
 * Low-level probes behind the integrity checks, isolated so the detection rules are unit-testable with fakes.
 * Every method must be safe to call off the main thread and must not throw for "not found".
 */
internal interface IntegrityProbes {
    fun fileExists(path: String): Boolean

    /** A system property (`ro.debuggable`, …) or null when it cannot be read. */
    fun systemProperty(name: String): String?

    fun buildFields(): BuildFields

    /** Which of [needles] (lowercase) occur, case-insensitively, in the text file at [path]; empty if unreadable. */
    fun scanFile(path: String, needles: Collection<String>): Set<String>

    /** True when a class with [name] can be loaded by the system or SDK class loader. */
    fun isClassLoadable(name: String): Boolean

    fun isDebuggerAttached(): Boolean
}

/**
 * Supplementary local integrity checks producing the Android codes of protocol §6.2.
 *
 * Security: every indicator only **raises** risk. Their absence proves nothing; a capable attacker (for example
 * Magisk with DenyList/Shamiko, or a renamed Frida gadget) can hide all of them. Play Integrity, verified on the
 * backend, is the primary integrity signal. The SDK never turns these into a verdict on the device.
 *
 * Each check runs independently: a probe that throws only skips its own check.
 */
internal class IntegrityDetector(private val probes: IntegrityProbes) {

    companion object {
        const val ROOT_SU_BINARY: String = "root.su_binary"
        const val ROOT_MAGISK: String = "root.magisk"
        const val ROOT_TEST_KEYS: String = "root.test_keys"
        const val ROOT_DANGEROUS_PROPS: String = "root.dangerous_props"
        const val EMULATOR_BUILD_PROPS: String = "emulator.build_props"
        const val HOOKING_FRIDA: String = "hooking.frida"
        const val HOOKING_XPOSED: String = "hooking.xposed"
        const val DEBUGGER_ATTACHED: String = "debugger.attached"

        /** Standard locations of an `su` binary. */
        val SU_PATHS: List<String> = listOf(
            "/system/bin/su", "/system/xbin/su", "/sbin/su", "/system/su", "/system/bin/.ext/.su",
            "/system/usr/we-need-root/su-backup", "/system/sd/xbin/su", "/system/bin/failsafe/su",
            "/data/local/su", "/data/local/bin/su", "/data/local/xbin/su", "/su/bin/su", "/vendor/bin/su",
            "/odm/bin/su", "/product/bin/su",
        )

        /** Files and directories Magisk leaves behind. */
        val MAGISK_PATHS: List<String> = listOf(
            "/sbin/.magisk", "/sbin/magisk", "/system/bin/magisk", "/system/xbin/magisk", "/data/adb/magisk",
            "/data/adb/magisk.db", "/data/adb/modules", "/cache/.disable_magisk", "/dev/.magisk.unblock",
            "/debug_ramdisk/magisk",
        )

        val FRIDA_MAP_NEEDLES: List<String> = listOf("frida-agent", "frida-gadget", "frida_agent", "libfrida")
        val XPOSED_MAP_NEEDLES: List<String> = listOf("xposedbridge", "libxposed", "liblspd", "lspd.dex", "edxposed", "libriru")
        val XPOSED_CLASSES: List<String> = listOf(
            "de.robv.android.xposed.XposedBridge",
            "de.robv.android.xposed.XposedHelpers",
            "org.lsposed.lspd.core.Main",
        )
        const val PROC_MAPS: String = "/proc/self/maps"
        const val PROC_MOUNTS: String = "/proc/self/mounts"

        const val MAX_INDICATORS: Int = 50
    }

    /** Runs all checks and returns the codes found, in a stable order, without duplicates. */
    fun detect(): List<String> {
        val found = LinkedHashSet<String>()
        fun check(code: String, test: () -> Boolean) {
            val hit = try { test() } catch (e: Exception) { false }
            if (hit) found += code
        }
        check(ROOT_SU_BINARY) { SU_PATHS.any(probes::fileExists) }
        check(ROOT_MAGISK) {
            MAGISK_PATHS.any(probes::fileExists) || probes.scanFile(PROC_MOUNTS, listOf("magisk")).isNotEmpty()
        }
        check(ROOT_TEST_KEYS) { probes.buildFields().tags?.contains("test-keys") == true }
        check(ROOT_DANGEROUS_PROPS) {
            probes.systemProperty("ro.debuggable")?.trim() == "1" || probes.systemProperty("ro.secure")?.trim() == "0"
        }
        check(EMULATOR_BUILD_PROPS) { looksLikeEmulator(probes.buildFields()) }
        // /proc/self/maps is read once for both hooking checks.
        val mapsHits = try { probes.scanFile(PROC_MAPS, FRIDA_MAP_NEEDLES + XPOSED_MAP_NEEDLES) } catch (e: Exception) { emptySet() }
        check(HOOKING_FRIDA) { FRIDA_MAP_NEEDLES.any { it in mapsHits } }
        check(HOOKING_XPOSED) { XPOSED_MAP_NEEDLES.any { it in mapsHits } || XPOSED_CLASSES.any(probes::isClassLoadable) }
        check(DEBUGGER_ATTACHED) { probes.isDebuggerAttached() }
        return found.take(MAX_INDICATORS)
    }

    /**
     * Build fingerprint/model/hardware/product matching the Android emulator (goldfish, ranchu, sdk_gphone,
     * generic) or other common emulators (Genymotion vbox86).
     */
    fun looksLikeEmulator(b: BuildFields): Boolean {
        val fingerprint = b.fingerprint.orEmpty().lowercase()
        val model = b.model.orEmpty().lowercase()
        val product = b.product.orEmpty().lowercase()
        val hardware = b.hardware.orEmpty().lowercase()
        val board = b.board.orEmpty().lowercase()
        val brand = b.brand.orEmpty().lowercase()
        val device = b.device.orEmpty().lowercase()
        val manufacturer = b.manufacturer.orEmpty().lowercase()
        return fingerprint.startsWith("generic") || fingerprint.startsWith("unknown/sdk") ||
            fingerprint.contains("sdk_gphone") || fingerprint.contains("/vbox86") ||
            hardware.contains("goldfish") || hardware.contains("ranchu") || hardware.contains("vbox86") ||
            board.contains("goldfish") || board.contains("ranchu") ||
            model.contains("sdk_gphone") || model.contains("google_sdk") || model.contains("emulator") ||
            model.contains("android sdk built for") ||
            product.contains("sdk_gphone") || product == "sdk" || product == "google_sdk" ||
            product.startsWith("sdk_") || product.contains("vbox86") ||
            (brand.startsWith("generic") && device.startsWith("generic")) ||
            manufacturer.contains("genymotion")
    }
}
