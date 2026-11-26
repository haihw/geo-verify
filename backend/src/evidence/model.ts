import type { Platform } from '../protocol/reasons.ts';

/**
 * Parsed, validated evidence (docs/protocol.md §6). Field names are camelCase versions of the
 * wire names. `null` always means "unknown", never "false".
 */
export type SectionStatus = 'collected' | 'unavailable' | 'not_requested';
export type UnavailableReason = 'permission_denied' | 'services_disabled' | 'timeout' | 'unsupported' | 'restricted' | 'error';
export type LocationPermission = 'precise' | 'approximate' | 'denied' | 'not_determined' | 'restricted' | 'unknown';
export type FixProvider = 'core_location' | 'fused' | 'gps' | 'network' | 'passive' | 'unknown';
export type ConnectionType = 'wifi' | 'cellular' | 'ethernet' | 'none' | 'other' | 'unknown';

export interface Fix {
  latitude: number;
  longitude: number;
  horizontalAccuracyM: number;
  altitudeM: number | null;
  verticalAccuracyM: number | null;
  speedMps: number | null;
  speedAccuracyMps: number | null;
  courseDeg: number | null;
  courseAccuracyDeg: number | null;
  timestampMs: number;
  ageMs: number | null;
  provider: FixProvider;
  simulated: boolean | null;
  fromAccessory: boolean | null;
}

export interface LocationSection {
  status: SectionStatus;
  reason: UnavailableReason | null;
  permission: LocationPermission;
  /** Oldest first. Empty unless status is `collected`. */
  fixes: Fix[];
  localAnomalies: string[];
}

export interface IntegritySection {
  status: SectionStatus;
  reason: UnavailableReason | null;
  indicators: string[];
}

export interface NetworkSection {
  status: SectionStatus;
  reason: UnavailableReason | null;
  connectionType: ConnectionType;
  vpnActive: boolean | null;
  proxyConfigured: boolean | null;
  carrierCountryIso: string | null;
}

export interface MotionSection {
  status: SectionStatus;
  reason: UnavailableReason | null;
  windowMs: number | null;
  sampleCount: number | null;
  accelMagnitudeMean: number | null;
  accelMagnitudeStddev: number | null;
  gyroMagnitudeMean: number | null;
  gyroMagnitudeStddev: number | null;
}

export interface Evidence {
  schemaVersion: string;
  challengeId: string;
  platform: Platform;
  sdk: { name: string; version: string };
  app: { appId: string; appVersion: string | null };
  device: {
    installId: string;
    osName: string;
    osVersion: string;
    model: string | null;
    utcOffsetMinutes: number | null;
  };
  collectedAtMs: number;
  collectionDurationMs: number | null;
  location: LocationSection;
  integrity: IntegritySection;
  network: NetworkSection;
  motion: MotionSection;
}
