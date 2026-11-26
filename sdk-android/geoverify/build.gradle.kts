import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    alias(libs.plugins.android.library)
    alias(libs.plugins.kotlin.android)
}

android {
    namespace = "com.geoverify.sdk"
    compileSdk = 36

    defaultConfig {
        minSdk = 24
        consumerProguardFiles("consumer-rules.pro")
    }

    buildTypes {
        release {
            // Libraries are shrunk by the consuming app; consumer-rules.pro travels with the AAR.
            isMinifyEnabled = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    testOptions {
        unitTests.isReturnDefaultValues = false
    }
}

kotlin {
    explicitApi()
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
    }
}

dependencies {
    implementation(libs.kotlinx.coroutines.android)
    implementation(libs.kotlinx.coroutines.play.services)
    implementation(libs.play.integrity)
    implementation(libs.play.services.location)

    testImplementation(libs.junit)
}

// Shared cross-platform fixtures live in the repository's test-vectors/ directory, next to sdk-android/.
val testVectorsDir: File = rootProject.layout.projectDirectory.dir("../test-vectors").asFile.canonicalFile
tasks.withType<Test>().configureEach {
    inputs.dir(testVectorsDir).withPropertyName("testVectors").withPathSensitivity(PathSensitivity.RELATIVE)
    systemProperty("geoverify.testVectorsDir", testVectorsDir.absolutePath)
    // Opt-in backend interop tests (BackendInteropTest): ../scripts/interop.sh sets GEOVERIFY_BACKEND_URL.
    val backendUrl = providers.environmentVariable("GEOVERIFY_BACKEND_URL").orElse("").get()
    inputs.property("geoverifyBackendUrl", backendUrl)
    systemProperty("geoverify.backendUrl", backendUrl)
}
