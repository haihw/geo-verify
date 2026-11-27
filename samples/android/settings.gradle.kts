pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
    // Same as sdk-android: resolve the plugins straight from their implementation artifacts, so offline builds
    // work from the local Gradle cache without the plugin-marker artifacts.
    resolutionStrategy {
        eachPlugin {
            when (requested.id.id) {
                "com.android.library" ->
                    useModule("com.android.tools.build:gradle:${requested.version}")
                "org.jetbrains.kotlin.android" ->
                    useModule("org.jetbrains.kotlin:kotlin-gradle-plugin:${requested.version}")
            }
        }
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
    // One set of versions: the SDK's own catalog (AGP, Kotlin, the SDK's dependencies).
    versionCatalogs {
        create("libs") {
            from(files("../../sdk-android/gradle/libs.versions.toml"))
        }
    }
}

rootProject.name = "geoverify-sample-android"

include(":app")

// The SDK module, built from source (sdk-android/README.md "Installation").
include(":geoverify")
project(":geoverify").projectDir = file("../../sdk-android/geoverify")
