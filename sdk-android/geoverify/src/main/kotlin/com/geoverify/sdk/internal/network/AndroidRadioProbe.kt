package com.geoverify.sdk.internal.network

import android.annotation.SuppressLint
import android.annotation.TargetApi
import android.content.Context
import android.content.pm.PackageManager
import android.net.wifi.ScanResult
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build
import android.telephony.CellIdentityGsm
import android.telephony.CellIdentityLte
import android.telephony.CellIdentityNr
import android.telephony.CellIdentityWcdma
import android.telephony.CellInfo
import android.telephony.CellInfoGsm
import android.telephony.CellInfoLte
import android.telephony.CellInfoNr
import android.telephony.CellInfoTdscdma
import android.telephony.CellInfoWcdma
import android.telephony.TelephonyManager
import com.geoverify.sdk.internal.evidence.CellType
import com.geoverify.sdk.internal.network.RadioEvidenceMapper.UNAVAILABLE
import com.geoverify.sdk.internal.network.RadioEvidenceMapper.legacyMcc
import com.geoverify.sdk.internal.network.RadioEvidenceMapper.legacyMnc
import com.geoverify.sdk.internal.network.RadioEvidenceMapper.widenCellId
import kotlinx.coroutines.suspendCancellableCoroutine
import java.util.concurrent.Executor
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Reads the radio environment from [WifiManager] (needs ACCESS_WIFI_STATE, declared by the SDK manifest) and
 * [TelephonyManager]. Both need ACCESS_FINE_LOCATION, which the app requests; [DefaultRadioCollector] checks it
 * before calling, and a revocation in between surfaces as `SecurityException`.
 *
 * The SDK never starts a Wi-Fi scan: it reads the results of the scans the system already ran.
 */
@SuppressLint("MissingPermission")
internal class AndroidRadioProbe(context: Context) : RadioProbe {

    // The application context: WifiManager obtained from an Activity context leaks it before API 24.
    private val context: Context = context.applicationContext ?: context

    override fun wifi(): WifiSnapshot {
        val manager = context.getSystemService(WifiManager::class.java) ?: return WifiSnapshot(emptyList(), null)
        val scans = manager.scanResults.orEmpty().map { it.toRaw() }
        return WifiSnapshot(scans, connectionInfo(manager)?.toRaw())
    }

    /** `ScanResult.SSID` is deprecated on API 33 for `getWifiSsid()`, but still set; read only for the `_nomap` check. */
    @Suppress("DEPRECATION")
    private fun ScanResult.toRaw(): RawWifiAp =
        RawWifiAp(bssid = BSSID, ssid = SSID, rssiDbm = level, frequencyMhz = frequency, timestampMicros = timestamp)

    /**
     * Deprecated on API 31+ in favour of a NetworkCallback, but still returns the associated BSSID to apps
     * holding ACCESS_FINE_LOCATION (`02:00:00:00:00:00` otherwise, which the mapper drops), without registering
     * anything.
     */
    @Suppress("DEPRECATION")
    private fun connectionInfo(manager: WifiManager): WifiInfo? = manager.connectionInfo

    private fun WifiInfo.toRaw(): RawWifiAp =
        RawWifiAp(bssid = bssid, ssid = ssid, rssiDbm = rssi, frequencyMhz = frequency, timestampMicros = null)

    override fun hasTelephony(): Boolean {
        val feature = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            PackageManager.FEATURE_TELEPHONY_RADIO_ACCESS
        } else {
            PackageManager.FEATURE_TELEPHONY
        }
        return context.packageManager.hasSystemFeature(feature) && telephony() != null
    }

    override suspend fun freshCells(): List<RawCell>? {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return null
        val manager = telephony() ?: return null
        return CellInfoUpdate.request(manager)?.mapNotNull { toRawCell(it) }
    }

    override fun cachedCells(): List<RawCell> =
        telephony()?.allCellInfo.orEmpty().mapNotNull { toRawCell(it) }

    private fun telephony(): TelephonyManager? = context.getSystemService(TelephonyManager::class.java)

    /** CDMA (and any technology this SDK does not know) → null: not reported. */
    private fun toRawCell(info: CellInfo): RawCell? {
        val registered = info.isRegistered
        val millis = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) info.timestampMillis else null
        @Suppress("DEPRECATION") // Superseded by getTimestampMillis() on API 30; same clock, used below it.
        val nanos = info.timeStamp
        return when (info) {
            is CellInfoLte -> {
                val id = info.cellIdentity
                val signal = info.cellSignalStrength
                val (mcc, mnc) = plmn(id)
                RawCell(
                    type = CellType.LTE, mcc = mcc, mnc = mnc,
                    areaCode = id.tac, cellId = widenCellId(id.ci), pci = id.pci,
                    signalDbm = signal.dbm, timingAdvance = signal.timingAdvance,
                    registered = registered, timestampMillis = millis, timestampNanos = nanos,
                )
            }
            is CellInfoWcdma -> {
                val id = info.cellIdentity
                val (mcc, mnc) = plmn(id)
                RawCell(
                    type = CellType.WCDMA, mcc = mcc, mnc = mnc,
                    areaCode = id.lac, cellId = widenCellId(id.cid), pci = id.psc,
                    signalDbm = info.cellSignalStrength.dbm, timingAdvance = UNAVAILABLE,
                    registered = registered, timestampMillis = millis, timestampNanos = nanos,
                )
            }
            is CellInfoGsm -> {
                val id = info.cellIdentity
                val signal = info.cellSignalStrength
                val (mcc, mnc) = plmn(id)
                RawCell(
                    type = CellType.GSM, mcc = mcc, mnc = mnc,
                    areaCode = id.lac, cellId = widenCellId(id.cid), pci = UNAVAILABLE,
                    signalDbm = signal.dbm,
                    timingAdvance = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) signal.timingAdvance else UNAVAILABLE,
                    registered = registered, timestampMillis = millis, timestampNanos = nanos,
                )
            }
            else -> if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) Api29Cells.toRawCell(info, registered, millis, nanos) else null
        }
    }

    @Suppress("DEPRECATION") // getMcc()/getMnc() below API 28, where the string forms do not exist.
    private fun plmn(id: CellIdentityLte): Pair<String?, String?> =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) id.mccString to id.mncString
        else legacyMcc(id.mcc) to legacyMnc(id.mnc)

    @Suppress("DEPRECATION")
    private fun plmn(id: CellIdentityWcdma): Pair<String?, String?> =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) id.mccString to id.mncString
        else legacyMcc(id.mcc) to legacyMnc(id.mnc)

    @Suppress("DEPRECATION")
    private fun plmn(id: CellIdentityGsm): Pair<String?, String?> =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) id.mccString to id.mncString
        else legacyMcc(id.mcc) to legacyMnc(id.mnc)

    /** NR and TD-SCDMA cell info exist from API 29; kept apart so older runtimes never resolve these classes. */
    @TargetApi(Build.VERSION_CODES.Q)
    private object Api29Cells {
        fun toRawCell(info: CellInfo, registered: Boolean, millis: Long?, nanos: Long): RawCell? {
            return when (info) {
                is CellInfoNr -> {
                    val id = info.cellIdentity as? CellIdentityNr ?: return null
                    RawCell(
                        type = CellType.NR, mcc = id.mccString, mnc = id.mncString,
                        areaCode = id.tac, cellId = id.nci, pci = id.pci,
                        signalDbm = info.cellSignalStrength.dbm, timingAdvance = UNAVAILABLE,
                        registered = registered, timestampMillis = millis, timestampNanos = nanos,
                    )
                }
                is CellInfoTdscdma -> {
                    val id = info.cellIdentity
                    RawCell(
                        type = CellType.TDSCDMA, mcc = id.mccString, mnc = id.mncString,
                        areaCode = id.lac, cellId = widenCellId(id.cid), pci = id.cpid,
                        signalDbm = info.cellSignalStrength.dbm, timingAdvance = UNAVAILABLE,
                        registered = registered, timestampMillis = millis, timestampNanos = nanos,
                    )
                }
                else -> null // CDMA, or a technology added after this SDK
            }
        }
    }

    /** `requestCellInfoUpdate` as a suspend call. The caller bounds the wait (1.5 s) and falls back to the cache. */
    @TargetApi(Build.VERSION_CODES.Q)
    private object CellInfoUpdate {
        private val direct = Executor { it.run() }

        suspend fun request(manager: TelephonyManager): List<CellInfo>? = suspendCancellableCoroutine { continuation ->
            val answered = AtomicBoolean(false)
            fun answer(result: Result<List<CellInfo>?>) {
                // At most one resume, whatever the platform calls; a resume after cancellation is ignored.
                if (answered.compareAndSet(false, true)) continuation.resumeWith(result)
            }
            val callback = object : TelephonyManager.CellInfoCallback() {
                override fun onCellInfo(cellInfo: List<CellInfo>) = answer(Result.success(cellInfo))
                override fun onError(errorCode: Int, detail: Throwable?) = answer(Result.success(null))
            }
            try {
                manager.requestCellInfoUpdate(direct, callback)
            } catch (e: SecurityException) {
                answer(Result.failure(e))
            } catch (e: UnsupportedOperationException) {
                answer(Result.failure(e))
            } catch (e: Exception) {
                answer(Result.success(null)) // e.g. "Telephony is null": use the cached cell info instead
            }
        }
    }
}
