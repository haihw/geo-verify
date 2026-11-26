# Privacy

GeoVerify collects the minimum needed to judge one location claim (AGENT.md §13).

## Collected per verification

| Data | Why | Notes |
|---|---|---|
| Up to 20 location fixes (coordinates, accuracy, speed, course, timestamps, mock flags) | The claim being verified | Collected only during the verification, then location updates stop |
| Install ID | Correlate an install's verifications (impossible travel, App Attest key binding) | Random UUID created by the SDK; not a hardware ID; kept in no-backup storage, so reset by reinstall and not carried to a new device by a backup restore |
| OS name/version, device model, UTC offset | Compatibility and a time-zone consistency check | No IMEI, serial, advertising ID or account |
| Integrity indicator codes | Supplementary tamper evidence | Codes only (`root.su_binary`), no file listings |
| Connection type, VPN/proxy flags, carrier country (Android) | Network consistency | No SSID, BSSID, cell ID or IP from the device |
| Motion aggregates (mean/std-dev of accelerometer and gyroscope magnitude) | Sensor/location consistency | No raw samples |
| Attestation (App Attest assertion / Play Integrity token) | App and device integrity | Contains no location |

The backend also sees the connection's **IP address**: used for IP intelligence during
the request, never logged or stored in metrics.

## Stored on the backend

| Data | Retention (default) | Notes |
|---|---|---|
| Challenges | TTL + 10 min | Needed for replay protection |
| Verification records (decision, reasons, triggered rules, score, selected fix) | 24 h (`retention.verificationRecordsMs`) | Lets the customer backend fetch the result |
| Location history | 24 h, last 5 per install (`retention.historyMs`) | `VERIFIED` only, rounded to 3 decimals (~110 m) |
| App Attest public keys + counters | Lifetime of the key | Public keys only |

Logs carry decision metadata (tenant, verification ID, decision, reason and rule codes,
latency), never coordinates, IPs, evidence or tokens. Metrics are aggregate counters.

## Consent and permissions

- The SDK never requests permissions. The customer app asks for location with its own
  purpose string, and the SDK respects a denial (`LOCATION_PERMISSION_DENIED`, no network call).
- Approximate location is respected; the backend reports `PRECISE_LOCATION_REQUIRED`
  when it is not accurate enough, instead of trying to get around it.
- Customers must disclose location verification in their privacy policy and app-store
  privacy labels (location: precise, used for app functionality and fraud prevention).
