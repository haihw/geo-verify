plugins {
    // AGP's artifact also provides com.android.application, which :app applies without a version.
    alias(libs.plugins.android.library) apply false
    alias(libs.plugins.kotlin.android) apply false
}

// Keep the SDK module's build output inside this project, so building the sample never writes into
// sdk-android/geoverify/build (which the SDK's own build owns).
project(":geoverify") {
    layout.buildDirectory.set(rootProject.layout.buildDirectory.dir("geoverify"))
}
