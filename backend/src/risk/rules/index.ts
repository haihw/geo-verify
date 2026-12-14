import type { Rule } from '../context.ts';
import {
  attestationDowngrade, attestationInvalid, attestationRequired, attestationRiskMetric, attestationRiskMetricUnavailable, attestationUnattested, deviceVerdict,
  playAppAccessRisk, playDeviceActivity, playLicensing, playProtect,
} from './attestation.ts';
import { clockSkew, fixAgeMismatch } from './clock.ts';
import { deviceFlagged, impossibleTravel } from './history.ts';
import { appTampering, debuggerAttached, emulator, hooking, rootOrJailbreak } from './integrity.ts';
import {
  locationAccuracy, locationDuplicateFixes, locationFutureFix, locationImplausibleValues, locationSimulated,
  locationStale, locationTeleport, locationTimeRegression, locationUnavailable,
} from './location.ts';
import { flatSensorSignal, stationaryWhileMoving } from './movement.ts';
import { anonymizingNetwork, ipLocationMismatch, timezoneMismatch } from './network.ts';
import { radioLocationMismatch } from './radio.ts';

/**
 * Default rule set. Order matters only as the tie-breaker when two signals have the same weight,
 * so reason lists are deterministic.
 */
export const DEFAULT_RULES: readonly Rule[] = [
  attestationInvalid, attestationRequired, attestationUnattested, attestationDowngrade, deviceVerdict, attestationRiskMetric, attestationRiskMetricUnavailable,
  playDeviceActivity, playProtect, playAppAccessRisk, playLicensing,
  locationUnavailable, locationSimulated, locationStale, locationAccuracy, locationTeleport,
  locationTimeRegression, locationFutureFix, locationDuplicateFixes, locationImplausibleValues,
  rootOrJailbreak, emulator, hooking, debuggerAttached, appTampering,
  radioLocationMismatch, ipLocationMismatch, anonymizingNetwork, timezoneMismatch,
  clockSkew, fixAgeMismatch,
  flatSensorSignal, stationaryWhileMoving,
  impossibleTravel, deviceFlagged,
];
