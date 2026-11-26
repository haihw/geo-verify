const EARTH_RADIUS_M = 6_371_008.8;
const toRad = (deg: number) => (deg * Math.PI) / 180;

/** Great-circle distance in metres (haversine). Same formula as both SDKs' local anomaly detector. */
export function haversineMeters(lat1: number, lon1: number, lat2: number, lon2: number): number {
  const dLat = toRad(lat2 - lat1);
  const dLon = toRad(lon2 - lon1);
  const a = Math.sin(dLat / 2) ** 2 + Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) * Math.sin(dLon / 2) ** 2;
  return 2 * EARTH_RADIUS_M * Math.asin(Math.min(1, Math.sqrt(a)));
}

/**
 * Speed needed to get from one point to another, after giving both points the benefit of their
 * accuracy radii. Returns 0 when the accuracy circles overlap.
 */
export function speedBeyondAccuracyMps(
  a: { latitude: number; longitude: number; accuracyM: number },
  b: { latitude: number; longitude: number; accuracyM: number },
  elapsedMs: number,
): number {
  const distance = haversineMeters(a.latitude, a.longitude, b.latitude, b.longitude) - a.accuracyM - b.accuracyM;
  if (distance <= 0) return 0;
  return distance / Math.max(elapsedMs / 1000, 0.001);
}
