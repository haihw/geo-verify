package com.example.geoapp

import android.Manifest
import android.app.Activity
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Bundle
import android.os.SystemClock
import android.util.Log
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.ProgressBar
import android.widget.TextView
import com.geoverify.sdk.Cancellable
import com.geoverify.sdk.GeoVerify
import com.geoverify.sdk.VerificationOptions
import java.util.Locale

class MainActivity : Activity() {
    private lateinit var backendUrl: EditText
    private lateinit var verifyButton: Button
    private lateinit var progress: ProgressBar
    private lateinit var resultGroup: View
    private lateinit var decision: TextView
    private lateinit var reasons: TextView
    private lateinit var verificationId: TextView
    private lateinit var location: TextView
    private lateinit var elapsed: TextView
    private lateinit var hint: TextView

    private var verifying = false
    private var inFlight: Cancellable? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        backendUrl = findViewById(R.id.backend_url)
        verifyButton = findViewById(R.id.verify_button)
        progress = findViewById(R.id.progress)
        resultGroup = findViewById(R.id.result_group)
        decision = findViewById(R.id.decision)
        reasons = findViewById(R.id.reasons)
        verificationId = findViewById(R.id.verification_id)
        location = findViewById(R.id.location)
        elapsed = findViewById(R.id.elapsed)
        hint = findViewById(R.id.hint)

        backendUrl.setText(SampleConfig.savedBackendUrl(this))
        findViewById<TextView>(R.id.client_key).text = getString(R.string.client_key, SampleConfig.CLIENT_KEY)
        verifyButton.setOnClickListener { onVerifyClicked() }

        // Debug-only test hook for scripted runs: `adb shell am start -n com.example.geoapp/.MainActivity --ez autoVerify true`
        // (grant location first: `adb shell pm grant com.example.geoapp android.permission.ACCESS_FINE_LOCATION`).
        // This launcher activity is exported, so any app can send the extra: it is honoured only in debuggable builds.
        // Do not copy this hook into a production app.
        val debuggable = (applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
        if (debuggable && savedInstanceState == null && intent.getBooleanExtra(EXTRA_AUTO_VERIFY, false)) onVerifyClicked()
    }

    override fun onDestroy() {
        // Releases location updates and sensors; the callback then runs once with CANCELLED.
        inFlight?.cancel()
        inFlight = null
        super.onDestroy()
    }

    private fun onVerifyClicked() {
        if (verifying) return
        SampleConfig.apply(this, backendUrl.text.toString().trim())
        // The SDK never prompts: the app asks for location itself.
        if (hasLocationPermission()) {
            startVerification()
        } else {
            requestPermissions(
                arrayOf(Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.ACCESS_COARSE_LOCATION),
                REQUEST_LOCATION,
            )
        }
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        // Verify whatever the answer: without permission the SDK returns LOCATION_PERMISSION_DENIED on the device.
        if (requestCode == REQUEST_LOCATION) startVerification()
    }

    private fun hasLocationPermission(): Boolean =
        checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED ||
            checkSelfPermission(Manifest.permission.ACCESS_COARSE_LOCATION) == PackageManager.PERMISSION_GRANTED

    private fun startVerification() {
        if (verifying) return
        setVerifying(true)
        val started = SystemClock.elapsedRealtime()
        val backend = backendUrl.text.toString().trim()
        // Callback API: runs exactly once, on the main thread.
        val handle = GeoVerify.verifyLocation(VerificationOptions(timeoutMillis = 20_000)) { result ->
            inFlight = null
            val outcome = Outcome.from(result, SystemClock.elapsedRealtime() - started)
            // The decision token is deliberately not logged: it is a bearer credential for your backend.
            Log.i(
                TAG,
                "decision=${outcome.decision} reasons=${outcome.reasons.joinToString(",")} " +
                    "verification_id=${outcome.verificationId ?: "-"} backend=$backend",
            )
            if (!isDestroyed) {
                setVerifying(false)
                render(outcome)
            }
        }
        if (verifying) inFlight = handle
    }

    private fun setVerifying(value: Boolean) {
        verifying = value
        verifyButton.isEnabled = !value
        verifyButton.setText(if (value) R.string.verifying else R.string.verify)
        progress.visibility = if (value) View.VISIBLE else View.GONE
    }

    private fun render(outcome: Outcome) {
        resultGroup.visibility = View.VISIBLE
        decision.text = outcome.decision
        decision.setTextColor(
            getColor(
                when (outcome.decision) {
                    "VERIFIED" -> R.color.verified
                    "SUSPICIOUS" -> R.color.suspicious
                    "REJECTED" -> R.color.rejected
                    else -> R.color.neutral
                },
            ),
        )
        reasons.text = outcome.reasons.joinToString("\n").ifEmpty { getString(R.string.none) }
        verificationId.text = outcome.verificationId ?: getString(R.string.local_result)
        location.text = outcome.location ?: getString(R.string.none)
        elapsed.text = String.format(Locale.US, "%.1f s", outcome.elapsedMillis / 1000.0)
        hint.text = outcome.hint.orEmpty()
        hint.visibility = if (outcome.hint == null) View.GONE else View.VISIBLE
    }

    private companion object {
        const val TAG = "GeoVerifySample"
        const val REQUEST_LOCATION = 1
        const val EXTRA_AUTO_VERIFY = "autoVerify"
    }
}
