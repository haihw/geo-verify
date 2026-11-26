package com.geoverify.sdk.internal.integrity

import com.geoverify.sdk.internal.evidence.SectionStatus
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class IntegrityDetectorTest {

    private val pixel = BuildFields(
        fingerprint = "google/husky/husky:15/AP4A.250105.002/12701944:user/release-keys",
        model = "Pixel 8 Pro", manufacturer = "Google", brand = "google", device = "husky",
        product = "husky", hardware = "husky", board = "husky", tags = "release-keys",
    )

    private class FakeProbes(
        val files: Set<String> = emptySet(),
        val props: Map<String, String> = mapOf("ro.debuggable" to "0", "ro.secure" to "1"),
        var build: BuildFields,
        val fileContents: Map<String, String> = emptyMap(),
        val classes: Set<String> = emptySet(),
        val debugger: Boolean = false,
        val throwOnFiles: Boolean = false,
    ) : IntegrityProbes {
        override fun fileExists(path: String): Boolean {
            if (throwOnFiles) throw SecurityException("denied")
            return path in files
        }
        override fun systemProperty(name: String): String? = props[name]
        override fun buildFields(): BuildFields = build
        override fun scanFile(path: String, needles: Collection<String>): Set<String> {
            val text = fileContents[path]?.lowercase() ?: return emptySet()
            return needles.filter { text.contains(it) }.toSet()
        }
        override fun isClassLoadable(name: String): Boolean = name in classes
        override fun isDebuggerAttached(): Boolean = debugger
    }

    private fun detect(probes: FakeProbes) = IntegrityDetector(probes).detect()

    @Test
    fun cleanDeviceHasNoIndicators() {
        val probes = FakeProbes(build = pixel, fileContents = mapOf("/proc/self/maps" to "7f00 r-xp /system/lib64/libc.so"))
        assertEquals(emptyList<String>(), detect(probes))
    }

    @Test
    fun rootIndicators() {
        assertEquals(listOf("root.su_binary"), detect(FakeProbes(build = pixel, files = setOf("/system/xbin/su"))))
        assertEquals(listOf("root.magisk"), detect(FakeProbes(build = pixel, files = setOf("/data/adb/magisk"))))
        assertEquals(
            listOf("root.magisk"),
            detect(FakeProbes(build = pixel, fileContents = mapOf("/proc/self/mounts" to "magisk /system/bin tmpfs ro 0 0"))),
        )
        assertEquals(listOf("root.test_keys"), detect(FakeProbes(build = pixel.copy(tags = "test-keys"))))
        assertEquals(listOf("root.dangerous_props"), detect(FakeProbes(build = pixel, props = mapOf("ro.debuggable" to "1"))))
        assertEquals(listOf("root.dangerous_props"), detect(FakeProbes(build = pixel, props = mapOf("ro.secure" to "0"))))
    }

    @Test
    fun emulatorBuildProps() {
        // Model from test-vectors/evidence/android-emulator-teleport.json.
        val emulator = BuildFields(
            fingerprint = "google/sdk_gphone64_arm64/emu64a:15/AE3A.240806.005/12228598:userdebug/dev-keys",
            model = "sdk_gphone64_arm64", manufacturer = "Google", brand = "google", device = "emu64a",
            product = "sdk_gphone64_arm64", hardware = "ranchu", board = "goldfish_arm64", tags = "dev-keys",
        )
        assertEquals(listOf("emulator.build_props"), detect(FakeProbes(build = emulator)))
        val detector = IntegrityDetector(FakeProbes(build = pixel))
        assertTrue(detector.looksLikeEmulator(pixel.copy(fingerprint = "generic/sdk/generic:7.0/NYC/123:eng/test-keys")))
        assertTrue(detector.looksLikeEmulator(pixel.copy(hardware = "goldfish")))
        assertTrue(detector.looksLikeEmulator(pixel.copy(model = "Android SDK built for x86")))
        assertTrue(detector.looksLikeEmulator(pixel.copy(product = "vbox86p", manufacturer = "Genymotion")))
        assertFalse(detector.looksLikeEmulator(pixel))
        assertFalse(detector.looksLikeEmulator(pixel.copy(model = "SM-A546E", brand = "samsung", product = "a54xnsxx", hardware = "s5e8835")))
    }

    @Test
    fun hookingAndDebugger() {
        val maps = "7f00 r-xp /data/local/tmp/re.frida.server/frida-agent-64.so\n7f10 r--p /system/framework/XposedBridge.jar"
        assertEquals(listOf("hooking.frida", "hooking.xposed"), detect(FakeProbes(build = pixel, fileContents = mapOf("/proc/self/maps" to maps))))
        assertEquals(listOf("hooking.xposed"), detect(FakeProbes(build = pixel, classes = setOf("de.robv.android.xposed.XposedBridge"))))
        assertEquals(listOf("debugger.attached"), detect(FakeProbes(build = pixel, debugger = true)))
    }

    @Test
    fun aFailingProbeOnlySkipsItsOwnCheckAndOrderIsStable() {
        val probes = FakeProbes(build = pixel.copy(tags = "test-keys"), debugger = true, throwOnFiles = true, props = mapOf("ro.debuggable" to "1"))
        assertEquals(listOf("root.test_keys", "root.dangerous_props", "debugger.attached"), detect(probes))
    }

    @Test
    fun allCodesMatchTheSchemaPattern() {
        val everything = FakeProbes(
            build = pixel.copy(tags = "test-keys", hardware = "ranchu"),
            files = setOf("/system/bin/su", "/sbin/.magisk"),
            props = mapOf("ro.debuggable" to "1"),
            fileContents = mapOf("/proc/self/maps" to "frida-gadget libxposed"),
            debugger = true,
        )
        val codes = detect(everything)
        assertEquals(8, codes.size)
        val pattern = Regex("^(root|jailbreak|emulator|hooking|debugger|tamper)\\.[a-z0-9_]{1,48}$")
        assertTrue(codes.all(pattern::matches))
    }

    @Test
    fun collectorWrapsIndicatorsInACollectedSection() = runBlocking {
        val section = DefaultIntegrityCollector(IntegrityDetector(FakeProbes(build = pixel, debugger = true)), Dispatchers.IO).collect()
        assertEquals(SectionStatus.COLLECTED, section.status)
        assertEquals(listOf("debugger.attached"), section.indicators)
    }
}
