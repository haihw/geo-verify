package com.example.geoapp

import android.app.Application

class SampleApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        // Initialise once, early (sdk-android/README.md "Initialisation"); the screen re-initialises
        // only when the backend URL is edited.
        SampleConfig.apply(this, SampleConfig.savedBackendUrl(this))
    }
}
