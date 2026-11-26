package com.geoverify.sdk.internal.sensor

import android.content.Context
import android.hardware.Sensor
import android.hardware.SensorEvent
import android.hardware.SensorEventListener
import android.hardware.SensorManager
import android.os.Handler
import android.os.HandlerThread
import java.util.concurrent.atomic.AtomicBoolean

/** [SensorManager] accelerometer and gyroscope. Events are delivered on a dedicated HandlerThread. */
internal class AndroidMotionSensorSource(context: Context) : MotionSensorSource {
    private val manager: SensorManager? = context.getSystemService(SensorManager::class.java)
    private val accelerometer: Sensor? get() = manager?.getDefaultSensor(Sensor.TYPE_ACCELEROMETER)
    private val gyroscope: Sensor? get() = manager?.getDefaultSensor(Sensor.TYPE_GYROSCOPE)

    override val hasAccelerometer: Boolean get() = accelerometer != null
    override val hasGyroscope: Boolean get() = gyroscope != null

    override fun start(samplingPeriodMicros: Int, sink: MotionSink): SensorRegistration {
        val sensorManager = manager ?: return SensorRegistration { }
        val stopped = AtomicBoolean(false)
        val listener = object : SensorEventListener {
            override fun onSensorChanged(event: SensorEvent) {
                if (stopped.get() || event.values.size < 3) return
                val v = event.values
                when (event.sensor.type) {
                    Sensor.TYPE_ACCELEROMETER -> sink.onAccelerometer(v[0], v[1], v[2])
                    Sensor.TYPE_GYROSCOPE -> sink.onGyroscope(v[0], v[1], v[2])
                }
            }

            override fun onAccuracyChanged(sensor: Sensor, accuracy: Int) = Unit
        }
        val thread = HandlerThread("GeoVerify-sensors").apply { start() }
        val handler = Handler(thread.looper)
        val registration = SensorRegistration {
            if (stopped.compareAndSet(false, true)) {
                try { sensorManager.unregisterListener(listener) } finally { thread.quitSafely() }
            }
        }
        try {
            accelerometer?.let { sensorManager.registerListener(listener, it, samplingPeriodMicros, handler) }
            gyroscope?.let { sensorManager.registerListener(listener, it, samplingPeriodMicros, handler) }
        } catch (e: Exception) {
            registration.stop()
            throw e
        }
        return registration
    }
}
