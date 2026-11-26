# Consumer R8/ProGuard rules for the GeoVerify Android SDK. They are merged into the app's configuration.
#
# The SDK does not use reflection on its own classes, so no keep rules are needed for the SDK itself: R8 may
# shrink and obfuscate everything the app does not reference. Play Integrity, Google Play services and
# kotlinx-coroutines ship their own consumer rules.

# The integrity probes look up framework and third-party class names by string (android.os.SystemProperties,
# Xposed/LSPosed). Those classes are not part of the app, so nothing needs to be kept; this only silences
# warnings if an app's configuration enables -warn for missing classes referenced by name.
-dontwarn de.robv.android.xposed.**
