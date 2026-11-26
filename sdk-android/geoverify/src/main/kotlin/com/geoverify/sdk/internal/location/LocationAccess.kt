package com.geoverify.sdk.internal.location

import com.geoverify.sdk.internal.evidence.LocationPermission

/**
 * Local preconditions checked before contacting the backend (sdk-api.md "Permissions"): if location permission
 * is denied or location services are off, the SDK returns locally without a challenge.
 */
internal interface LocationAccess {
    /** PRECISE when FINE is granted, APPROXIMATE when only COARSE is granted, otherwise DENIED. */
    fun permission(): LocationPermission

    /** True when the device location setting is on. */
    fun isLocationEnabled(): Boolean
}
