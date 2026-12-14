import { CHALLENGE_ID_PATTERN } from '../util/ids.ts';
import { isObject, type JsonObject } from '../util/json.ts';
import type {
  CellTower, CellType, ConnectionType, DeviceCheckSection, Evidence, Fix, FixProvider, IntegritySection, LocationPermission,
  LocationSection, MotionSection, NetworkSection, RadioSection, SectionStatus, UnavailableReason, WifiAccessPoint,
} from './model.ts';

/**
 * Validates untrusted evidence bytes against schema 1.x (schema/evidence-v1.schema.json) and
 * converts them to the internal model. Every type and range is checked here so that the risk
 * rules can assume well-formed input. Unknown fields are ignored (forward compatibility).
 */
export type ParseResult = { ok: true; evidence: Evidence } | { ok: false; issues: string[] };

const STATUSES = ['collected', 'unavailable', 'not_requested'] as const;
const REASONS = ['permission_denied', 'services_disabled', 'timeout', 'unsupported', 'restricted', 'error'] as const;
const PERMISSIONS = ['precise', 'approximate', 'denied', 'not_determined', 'restricted', 'unknown'] as const;
const PROVIDERS = ['core_location', 'fused', 'gps', 'network', 'passive', 'unknown'] as const;
const CONNECTIONS = ['wifi', 'cellular', 'ethernet', 'none', 'other', 'unknown'] as const;
const INDICATOR = /^(root|jailbreak|emulator|hooking|debugger|tamper)\.[a-z0-9_]{1,48}$/;
const ANOMALY = /^[a-z_]{1,48}$/;
const INSTALL_ID = /^[0-9a-fA-F-]{36}$/;
const SCHEMA_VERSION = /^1\.[0-9]+$/;
const MAX_FIXES = 20;
const BASE64 = /^[A-Za-z0-9+/]+={0,2}$/;
const MAX_DEVICE_TOKEN = 16_384;
const CELL_TYPES = ['gsm', 'wcdma', 'tdscdma', 'lte', 'nr'] as const;
const BSSID = /^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/;
const MCC = /^[0-9]{3}$/;
const MNC = /^[0-9]{2,3}$/;
const MAX_WIFI = 50;
const MAX_CELLS = 16;
const MAX_RADIO_AGE_MS = 86_400_000;

interface NumberRule { min?: number; max?: number; exclusiveMin?: number; exclusiveMax?: number; integer?: boolean }

class Reader {
  readonly issues: string[] = [];

  object(parent: JsonObject, key: string, path: string, required: boolean): JsonObject | null {
    const value = parent[key];
    if (value === undefined || value === null) {
      if (required) this.issues.push(`${path}: required object`);
      return null;
    }
    if (!isObject(value)) {
      this.issues.push(`${path}: must be an object`);
      return null;
    }
    return value;
  }

  string(parent: JsonObject, key: string, path: string, opts: { required: boolean; max: number; pattern?: RegExp }): string | null {
    const value = parent[key];
    if (value === undefined || value === null) {
      if (opts.required) this.issues.push(`${path}: required string`);
      return null;
    }
    if (typeof value !== 'string') {
      this.issues.push(`${path}: must be a string`);
      return null;
    }
    if (value.length > opts.max) this.issues.push(`${path}: longer than ${opts.max}`);
    else if (opts.pattern && !opts.pattern.test(value)) this.issues.push(`${path}: invalid format`);
    else if (opts.required && value.length === 0) this.issues.push(`${path}: must not be empty`);
    return value;
  }

  number(parent: JsonObject, key: string, path: string, required: boolean, rule: NumberRule): number | null {
    const value = parent[key];
    if (value === undefined || value === null) {
      if (required) this.issues.push(`${path}: required number`);
      return null;
    }
    if (typeof value !== 'number' || !Number.isFinite(value)) {
      this.issues.push(`${path}: must be a finite number`);
      return null;
    }
    if (rule.integer && !Number.isSafeInteger(value)) this.issues.push(`${path}: must be an integer`);
    if (rule.min !== undefined && value < rule.min) this.issues.push(`${path}: below ${rule.min}`);
    if (rule.max !== undefined && value > rule.max) this.issues.push(`${path}: above ${rule.max}`);
    if (rule.exclusiveMin !== undefined && value <= rule.exclusiveMin) this.issues.push(`${path}: must be > ${rule.exclusiveMin}`);
    if (rule.exclusiveMax !== undefined && value >= rule.exclusiveMax) this.issues.push(`${path}: must be < ${rule.exclusiveMax}`);
    return value;
  }

  boolean(parent: JsonObject, key: string, path: string): boolean | null {
    const value = parent[key];
    if (value === undefined || value === null) return null;
    if (typeof value !== 'boolean') {
      this.issues.push(`${path}: must be a boolean or null`);
      return null;
    }
    return value;
  }

  oneOf<T extends string>(parent: JsonObject, key: string, path: string, allowed: readonly T[], fallback: T | null): T | null {
    const value = parent[key];
    if (value === undefined || value === null) {
      if (fallback === null) this.issues.push(`${path}: required`);
      return fallback;
    }
    if (typeof value !== 'string' || !(allowed as readonly string[]).includes(value)) {
      this.issues.push(`${path}: must be one of ${allowed.join(', ')}`);
      return fallback;
    }
    return value as T;
  }

  stringArray(parent: JsonObject, key: string, path: string, max: number, pattern: RegExp): string[] {
    const value = parent[key];
    if (value === undefined || value === null) return [];
    if (!Array.isArray(value)) {
      this.issues.push(`${path}: must be an array`);
      return [];
    }
    if (value.length > max) this.issues.push(`${path}: more than ${max} items`);
    const out: string[] = [];
    value.slice(0, max).forEach((item, i) => {
      if (typeof item !== 'string' || !pattern.test(item)) this.issues.push(`${path}[${i}]: invalid code`);
      else out.push(item);
    });
    return [...new Set(out)];
  }

  /** An array of objects; anything else is an issue. Items beyond `max` are not read. */
  objectArray(parent: JsonObject, key: string, path: string, max: number): JsonObject[] {
    const value = parent[key];
    if (value === undefined || value === null) return [];
    if (!Array.isArray(value)) {
      this.issues.push(`${path}: must be an array`);
      return [];
    }
    if (value.length > max) this.issues.push(`${path}: more than ${max} items`);
    const out: JsonObject[] = [];
    value.slice(0, max).forEach((item, i) => {
      if (isObject(item)) out.push(item);
      else this.issues.push(`${path}[${i}]: must be an object`);
    });
    return out;
  }

  status(section: JsonObject, path: string): { status: SectionStatus; reason: UnavailableReason | null } {
    const status = this.oneOf(section, 'status', `${path}.status`, STATUSES, null) ?? 'unavailable';
    const reason = this.oneOf<UnavailableReason>(section, 'reason', `${path}.reason`, REASONS, 'error');
    return { status, reason: section['reason'] === undefined || section['reason'] === null ? null : reason };
  }
}

export function parseEvidence(bytes: Uint8Array): ParseResult {
  let raw: unknown;
  try {
    raw = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  } catch {
    return { ok: false, issues: ['evidence: not valid UTF-8 JSON'] };
  }
  if (!isObject(raw)) return { ok: false, issues: ['evidence: must be a JSON object'] };

  const r = new Reader();
  const schemaVersion = r.string(raw, 'schema_version', 'schema_version', { required: true, max: 16, pattern: SCHEMA_VERSION });
  const challengeId = r.string(raw, 'challenge_id', 'challenge_id', { required: true, max: 80, pattern: CHALLENGE_ID_PATTERN });
  const platform = r.oneOf(raw, 'platform', 'platform', ['ios', 'android'] as const, null);

  const sdkObj = r.object(raw, 'sdk', 'sdk', true) ?? {};
  const sdk = {
    name: r.string(sdkObj, 'name', 'sdk.name', { required: true, max: 64 }) ?? '',
    version: r.string(sdkObj, 'version', 'sdk.version', { required: true, max: 32 }) ?? '',
  };
  const appObj = r.object(raw, 'app', 'app', true) ?? {};
  const app = {
    appId: r.string(appObj, 'app_id', 'app.app_id', { required: true, max: 255 }) ?? '',
    appVersion: r.string(appObj, 'app_version', 'app.app_version', { required: false, max: 64 }),
  };
  const deviceObj = r.object(raw, 'device', 'device', true) ?? {};
  const device = {
    installId: r.string(deviceObj, 'install_id', 'device.install_id', { required: true, max: 36, pattern: INSTALL_ID }) ?? '',
    osName: r.string(deviceObj, 'os_name', 'device.os_name', { required: true, max: 32 }) ?? '',
    osVersion: r.string(deviceObj, 'os_version', 'device.os_version', { required: true, max: 32 }) ?? '',
    model: r.string(deviceObj, 'model', 'device.model', { required: false, max: 64 }),
    utcOffsetMinutes: r.number(deviceObj, 'utc_offset_minutes', 'device.utc_offset_minutes', false, { min: -840, max: 840, integer: true }),
  };
  const collectedAtMs = r.number(raw, 'collected_at_ms', 'collected_at_ms', true, { min: 0, integer: true });
  const collectionDurationMs = r.number(raw, 'collection_duration_ms', 'collection_duration_ms', false, { min: 0, max: 600_000, integer: true });

  const location = readLocation(r, r.object(raw, 'location', 'location', true));
  const integrity = readIntegrity(r, r.object(raw, 'integrity', 'integrity', false));
  const network = readNetwork(r, r.object(raw, 'network', 'network', false));
  const motion = readMotion(r, r.object(raw, 'motion', 'motion', false));
  const deviceCheck = readDeviceCheck(r, r.object(raw, 'device_check', 'device_check', false));
  const radio = readRadio(r, r.object(raw, 'radio', 'radio', false));

  if (r.issues.length > 0 || !schemaVersion || !challengeId || !platform || collectedAtMs === null) {
    return { ok: false, issues: r.issues.length > 0 ? r.issues : ['evidence: incomplete'] };
  }
  return {
    ok: true,
    evidence: {
      schemaVersion, challengeId, platform, sdk, app, device,
      collectedAtMs, collectionDurationMs, location, integrity, network, motion, deviceCheck, radio,
    },
  };
}

function readLocation(r: Reader, obj: JsonObject | null): LocationSection {
  if (!obj) return { status: 'unavailable', reason: 'error', permission: 'unknown', fixes: [], localAnomalies: [] };
  const { status, reason } = r.status(obj, 'location');
  const permission = r.oneOf<LocationPermission>(obj, 'permission', 'location.permission', PERMISSIONS, 'unknown') ?? 'unknown';
  const localAnomalies = r.stringArray(obj, 'local_anomalies', 'location.local_anomalies', 20, ANOMALY);
  const fixes: Fix[] = [];
  const rawFixes = obj['fixes'];
  if (rawFixes !== undefined && rawFixes !== null && !Array.isArray(rawFixes)) {
    r.issues.push('location.fixes: must be an array');
  } else if (Array.isArray(rawFixes)) {
    if (rawFixes.length > MAX_FIXES) r.issues.push(`location.fixes: more than ${MAX_FIXES} fixes`);
    rawFixes.slice(0, MAX_FIXES).forEach((item, i) => {
      const path = `location.fixes[${i}]`;
      if (!isObject(item)) {
        r.issues.push(`${path}: must be an object`);
        return;
      }
      const fix = readFix(r, item, path);
      if (fix) fixes.push(fix);
    });
  }
  if (status === 'collected' && fixes.length === 0) r.issues.push('location.fixes: at least one fix is required when status is collected');
  return { status, reason, permission, fixes: status === 'collected' ? fixes : [], localAnomalies };
}

function readFix(r: Reader, o: JsonObject, path: string): Fix | null {
  const latitude = r.number(o, 'latitude', `${path}.latitude`, true, { min: -90, max: 90 });
  const longitude = r.number(o, 'longitude', `${path}.longitude`, true, { min: -180, max: 180 });
  const horizontalAccuracyM = r.number(o, 'horizontal_accuracy_m', `${path}.horizontal_accuracy_m`, true, { exclusiveMin: 0, max: 1_000_000 });
  const timestampMs = r.number(o, 'timestamp_ms', `${path}.timestamp_ms`, true, { min: 0, integer: true });
  const fix: Fix = {
    latitude: latitude ?? 0,
    longitude: longitude ?? 0,
    horizontalAccuracyM: horizontalAccuracyM ?? 0,
    altitudeM: r.number(o, 'altitude_m', `${path}.altitude_m`, false, { min: -12_000, max: 100_000 }),
    verticalAccuracyM: r.number(o, 'vertical_accuracy_m', `${path}.vertical_accuracy_m`, false, { min: 0, max: 100_000 }),
    speedMps: r.number(o, 'speed_mps', `${path}.speed_mps`, false, { min: 0, max: 2000 }),
    speedAccuracyMps: r.number(o, 'speed_accuracy_mps', `${path}.speed_accuracy_mps`, false, { min: 0, max: 2000 }),
    courseDeg: r.number(o, 'course_deg', `${path}.course_deg`, false, { min: 0, exclusiveMax: 360 }),
    courseAccuracyDeg: r.number(o, 'course_accuracy_deg', `${path}.course_accuracy_deg`, false, { min: 0, max: 360 }),
    timestampMs: timestampMs ?? 0,
    ageMs: r.number(o, 'age_ms', `${path}.age_ms`, false, { min: -86_400_000, max: 86_400_000, integer: true }),
    provider: r.oneOf<FixProvider>(o, 'provider', `${path}.provider`, PROVIDERS, 'unknown') ?? 'unknown',
    simulated: r.boolean(o, 'simulated', `${path}.simulated`),
    fromAccessory: r.boolean(o, 'from_accessory', `${path}.from_accessory`),
  };
  return latitude === null || longitude === null || horizontalAccuracyM === null || timestampMs === null ? null : fix;
}

function readIntegrity(r: Reader, obj: JsonObject | null): IntegritySection {
  if (!obj) return { status: 'not_requested', reason: null, indicators: [] };
  const { status, reason } = r.status(obj, 'integrity');
  return { status, reason, indicators: status === 'collected' ? r.stringArray(obj, 'indicators', 'integrity.indicators', 50, INDICATOR) : [] };
}

function readNetwork(r: Reader, obj: JsonObject | null): NetworkSection {
  if (!obj) return { status: 'not_requested', reason: null, connectionType: 'unknown', vpnActive: null, proxyConfigured: null, carrierCountryIso: null };
  const { status, reason } = r.status(obj, 'network');
  return {
    status,
    reason,
    connectionType: r.oneOf<ConnectionType>(obj, 'connection_type', 'network.connection_type', CONNECTIONS, 'unknown') ?? 'unknown',
    vpnActive: r.boolean(obj, 'vpn_active', 'network.vpn_active'),
    proxyConfigured: r.boolean(obj, 'proxy_configured', 'network.proxy_configured'),
    carrierCountryIso: r.string(obj, 'carrier_country_iso', 'network.carrier_country_iso', { required: false, max: 2, pattern: /^[a-z]{2}$/ }),
  };
}

function readMotion(r: Reader, obj: JsonObject | null): MotionSection {
  const empty: MotionSection = {
    status: 'not_requested', reason: null, windowMs: null, sampleCount: null,
    accelMagnitudeMean: null, accelMagnitudeStddev: null, gyroMagnitudeMean: null, gyroMagnitudeStddev: null,
  };
  if (!obj) return empty;
  const { status, reason } = r.status(obj, 'motion');
  if (status !== 'collected') return { ...empty, status, reason };
  const stat = (key: string) => r.number(obj, key, `motion.${key}`, false, { min: 0, max: 1000 });
  return {
    status,
    reason,
    windowMs: r.number(obj, 'window_ms', 'motion.window_ms', false, { min: 0, max: 60_000, integer: true }),
    sampleCount: r.number(obj, 'sample_count', 'motion.sample_count', false, { min: 0, max: 100_000, integer: true }),
    accelMagnitudeMean: stat('accel_magnitude_mean'),
    accelMagnitudeStddev: stat('accel_magnitude_stddev'),
    gyroMagnitudeMean: stat('gyro_magnitude_mean'),
    gyroMagnitudeStddev: stat('gyro_magnitude_stddev'),
  };
}

function readDeviceCheck(r: Reader, obj: JsonObject | null): DeviceCheckSection {
  if (!obj) return { status: 'not_requested', reason: null, token: null };
  const { status, reason } = r.status(obj, 'device_check');
  if (status !== 'collected') return { status, reason, token: null };
  const token = r.string(obj, 'token', 'device_check.token', { required: true, max: MAX_DEVICE_TOKEN, pattern: BASE64 });
  return { status, reason, token: token && token.length <= MAX_DEVICE_TOKEN && BASE64.test(token) ? token : null };
}

function readRadio(r: Reader, obj: JsonObject | null): RadioSection {
  if (!obj) return { status: 'not_requested', reason: null, wifi: [], cells: [] };
  const { status, reason } = r.status(obj, 'radio');
  if (status !== 'collected') return { status, reason, wifi: [], cells: [] };
  const wifi = r.objectArray(obj, 'wifi', 'radio.wifi', MAX_WIFI).map((ap, i): WifiAccessPoint | null => {
    const path = `radio.wifi[${i}]`;
    const bssid = r.string(ap, 'bssid', `${path}.bssid`, { required: true, max: 17, pattern: BSSID });
    const out = {
      bssid: bssid ?? '',
      rssiDbm: r.number(ap, 'rssi_dbm', `${path}.rssi_dbm`, false, { min: -127, max: 0, integer: true }),
      frequencyMhz: r.number(ap, 'frequency_mhz', `${path}.frequency_mhz`, false, { min: 2000, max: 8000, integer: true }),
      connected: r.boolean(ap, 'connected', `${path}.connected`),
      ageMs: r.number(ap, 'age_ms', `${path}.age_ms`, false, { min: 0, max: MAX_RADIO_AGE_MS, integer: true }),
    };
    return bssid && BSSID.test(bssid) ? out : null;
  });
  const cells = r.objectArray(obj, 'cells', 'radio.cells', MAX_CELLS).map((c, i): CellTower | null => {
    const path = `radio.cells[${i}]`;
    const type = r.oneOf<CellType>(c, 'type', `${path}.type`, CELL_TYPES, null);
    const out = {
      type: type ?? 'lte',
      mcc: r.string(c, 'mcc', `${path}.mcc`, { required: false, max: 3, pattern: MCC }),
      mnc: r.string(c, 'mnc', `${path}.mnc`, { required: false, max: 3, pattern: MNC }),
      areaCode: r.number(c, 'area_code', `${path}.area_code`, false, { min: 0, max: 16_777_215, integer: true }),
      cellId: r.number(c, 'cell_id', `${path}.cell_id`, false, { min: 0, max: 68_719_476_735, integer: true }),
      pci: r.number(c, 'pci', `${path}.pci`, false, { min: 0, max: 1007, integer: true }),
      signalDbm: r.number(c, 'signal_dbm', `${path}.signal_dbm`, false, { min: -160, max: 0, integer: true }),
      timingAdvance: r.number(c, 'timing_advance', `${path}.timing_advance`, false, { min: 0, max: 4000, integer: true }),
      registered: r.boolean(c, 'registered', `${path}.registered`),
      ageMs: r.number(c, 'age_ms', `${path}.age_ms`, false, { min: 0, max: MAX_RADIO_AGE_MS, integer: true }),
    };
    return type ? out : null;
  });
  // Any issue above already fails the whole document; the filters only satisfy the types.
  return { status, reason, wifi: wifi.filter((x) => x !== null), cells: cells.filter((x) => x !== null) };
}
