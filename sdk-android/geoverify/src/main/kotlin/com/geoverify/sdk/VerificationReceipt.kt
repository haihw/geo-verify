package com.geoverify.sdk

/**
 * Proof that the backend evaluated a verification. Present on every result that carries a server decision.
 *
 * Forward [decisionToken] to **your** backend and verify it there: check the EdDSA signature against the JWKS at
 * `GET /v1/keys`, the `aud` (your tenant), `exp`, and that `jti` has not been seen before. Alternatively call
 * `GET /v1/verifications/{verificationId}` from your backend with your secret key. Only then unlock value.
 *
 * Security: the decision shown on the device is a convenience. A tampered app can display any result it likes,
 * but it cannot forge a signed decision token. Treat the token as a short-lived credential: send it only to your
 * own backend over TLS and do not log it. [toString] omits it for that reason.
 *
 * Example:
 * ```kotlin
 * result.receipt?.let { receipt ->
 *     myBackend.confirmLocation(verificationId = receipt.verificationId, token = receipt.decisionToken)
 * }
 * ```
 *
 * @property verificationId Server identifier of the verification (`ver_…`).
 * @property decisionToken Compact JWS signed by the verification backend, carrying the decision, reasons,
 *   assurance and location the decision applies to.
 */
public data class VerificationReceipt(
    public val verificationId: String,
    public val decisionToken: String,
) {
    /** Returns the verification ID only; the decision token is redacted so it does not end up in logs. */
    override fun toString(): String = "VerificationReceipt(verificationId=$verificationId, decisionToken=<redacted>)"
}
