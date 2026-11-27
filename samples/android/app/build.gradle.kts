import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("com.android.application")
    alias(libs.plugins.kotlin.android)
}

val playIntegrityCloudProjectNumber: String =
    providers.gradleProperty("geoverify.playIntegrityCloudProjectNumber").orElse("0").get()
require(playIntegrityCloudProjectNumber.toLongOrNull() != null) {
    "geoverify.playIntegrityCloudProjectNumber must be a number, got '$playIntegrityCloudProjectNumber'"
}

android {
    namespace = "com.example.geoapp"
    compileSdk = 36

    defaultConfig {
        // Registered for tenant "demo" in backend/config/dev.json.
        applicationId = "com.example.geoapp"
        minSdk = 24
        targetSdk = 36
        versionCode = 1
        versionName = "0.1.0"

        buildConfigField("long", "PLAY_INTEGRITY_CLOUD_PROJECT_NUMBER", "${playIntegrityCloudProjectNumber}L")
    }

    buildFeatures {
        buildConfig = true
    }

    buildTypes {
        release {
            isMinifyEnabled = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
    }
}

dependencies {
    implementation(project(":geoverify"))
}
