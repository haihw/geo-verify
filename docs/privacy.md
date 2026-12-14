# Privacy

GeoVerify collects the minimum needed to judge one location claim (AGENT.md §13).

## Collected per verification

| Data | Why | Notes |
|---|---|---|
| Up to 20 location fixes (coordinates, accuracy, speed, course, timestamps, mock flags) | The claim being verified | Collected only during the verification, then location updates stop |
| Install ID | Correlate an install's verifications (impossible travel, App Attest key binding) | Random UUID created by the SDK; not a hardware ID; kept in no-backup storage, so reset by reinstall and not carried to a new device by a backup restore |
| OS name/version, device model, UTC offset | Compatibility and a time-zone consistency check | No IMEI, serial, advertising ID or account |
| Integrity indicator codes | Supplementary tamper evidence | Codes only (`root.su_binary`), no file listings |
| Connection type, VPN/proxy flags, carrier country (Android) | Network consistency | No SSID or IP from the device |
| Radio environment, only when the backend has a radio locator: BSSIDs of visible Wi-Fi access points (iOS: the connected one only), signal and frequency; identities, signal and timing advance of visible cells (Android) | A location estimate that location spoofing does not move ([protocol §6.4](protocol.md#64-radio-environment-schema-12)) | Never the network name (SSID). Access points marked `_nomap`, randomized and phone-hotspot addresses are left out on the device. Collected once during the verification; the SDK never starts a Wi-Fi scan. Off unless the operator configures a locator |
| Motion aggregates (mean/std-dev of accelerometer and gyroscope magnitude) | Sensor/location consistency | No raw samples |
| Attestation (App Attest assertion / Play Integrity token) | App and device integrity | Contains no location |
| DeviceCheck device token (iOS, only when the tenant opts into DeviceCheck flags) | Device reputation across reinstalls | Opaque, Apple-encrypted, short-lived; the backend cannot read an identifier from it. Forwarded to Apple during the request, never stored or logged |
| `context` (optional, from the customer's backend) | Binds the decision token to the customer's session (`ctx` claim) | Opaque one-time value; GeoVerify does not interpret it |
| `subject` (optional, from the customer's backend) | Binds the token to the account (`subj` claim); account-level history and attestation state, only when the customer backend registered it with the context (`POST /v1/verification-contexts`) | Must be an opaque handle such as an HMAC of the user ID, never a raw user ID, email or phone number. The SDKs and the backend accept only 1–128 URL-safe characters, which rules out most raw identifiers such as email addresses |

The backend also sees the connection's **IP address**: used for IP intelligence during
the request, never logged or stored in metrics. It is held in memory as a rate-limit key
(the IPv6 /64 prefix, not the full address, for IPv6) until its bucket refills: about a
minute, or up to a day for the App Attest registration limit.

## Stored on the backend

| Data | Retention (default) | Notes |
|---|---|---|
| Challenges | TTL + 10 min | Needed for replay protection |
| Verification records (decision, reasons, triggered rules, score, selected fix, `context`, `subject`) | 24 h (`retention.verificationRecordsMs`) | Lets the customer backend fetch the result |
| Location history | 24 h, last 5 per install and per `subject` (`retention.historyMs`) | `VERIFIED` only, rounded to 3 decimals (~110 m) |
| Installs and `subject`s that attested | 90 days since the last attestation (`retention.attestedSubjectsMs`) | The identifier and a timestamp, nothing else. Detects an install or account that stops attesting |
| App Attest public keys + counters | Lifetime of the key | Public keys only |
| App Attest receipt + risk metric per key | Lifetime of the key | Apple's receipt for the key and one number: keys attested for this app on the device in 30 days |
| Verification events: decision, reasons, triggered rules, score, features, join keys, shadow-model results | 90 days (`events.retentionMs`) | For measuring and training rules and models. No coordinates finer than a ~11 km cell, no IP address, and no install ID, account handle, context, evidence or token in clear. Install, account and network (/24 or /48) keys are tenant-scoped HMAC pseudonyms |
| Outcomes reported by the customer: label, category, source, two timestamps | 90 days (`events.retentionMs`) | Enumerations only: there is no free-text field |

**BSSIDs and cell identities are not stored.** They are used during the request to look up a
position and then dropped: verification records, events, logs and metrics keep only counts, the
radio type, the serving cell's country code (MCC), and the distance between the radio estimate and
the fix. A BSSID is a stable hardware identifier of the access point, and a home router's BSSID
locates a home, which is why none of it is kept.

**At Google (only with `radioLocator.provider: "google"`):** the BSSIDs, signal strengths and cell
identities of one verification are sent to the Google Geolocation API to get a position. Google is
then a processor of that data under the operator's agreement with Google; no SSID, IP address of the
device, install ID or account handle is sent. The `static` locator keeps everything on the backend.

**At Apple:** with DeviceCheck flags on, Apple stores two bits per device for the customer's developer team
(and the month they last changed). GeoVerify sets one of them only after a hard-fraud rejection; the bit
says nothing else about the user. Apple does not tell the developer which device it is.

Events are pseudonymous, not anonymous: whoever holds the pseudonym key
(`events.pseudonymKeyPath`) can test a guessed install ID or account handle against them,
so the key is kept like the signing key, and the events are personal data where the GDPR or
similar laws apply. Their purpose is fraud prevention for the tenant that sent them. Using
them across tenants (shared reputation) is not built and would need each customer's
agreement. `events.store: "none"` turns collection off.

Logs carry decision metadata (tenant, verification ID, decision, reason and rule codes,
latency), never coordinates, IPs, evidence or tokens. Metrics are aggregate counters.

## Consent and permissions

- The SDK never requests permissions. The customer app asks for location with its own
  purpose string, and the SDK respects a denial (`LOCATION_PERMISSION_DENIED`, no network call).
- Approximate location is respected; the backend reports `PRECISE_LOCATION_REQUIRED`
  when it is not accurate enough, instead of trying to get around it.
- Customers must disclose location verification in their privacy policy and app-store
  privacy labels (location: precise, used for app functionality and fraud prevention).
