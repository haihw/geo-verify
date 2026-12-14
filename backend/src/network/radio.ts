import type { CellTower, CellType, Evidence, WifiAccessPoint } from '../evidence/model.ts';
import { haversineMeters } from '../util/geo.ts';

/**
 * Where the visible Wi-Fi access points and cells say the device is (docs/protocol.md §6.4). It
 * does not come from the device's location APIs, so a mock location app or a hooked
 * CoreLocation that moves the GPS fix does not move it.
 */
export interface RadioEstimate {
  latitude: number;
  longitude: number;
  /** Radius, metres. A few tens for Wi-Fi, hundreds to thousands for cells. */
  accuracyM: number;
  /** `wifi` when at least one access point was located; `cell` when only cells were. */
  source: 'wifi' | 'cell';
  matchedWifi: number;
  matchedCells: number;
}

/** An estimate plus the age of the oldest observation behind it (for the movement allowance). */
export type LocatedRadio = RadioEstimate & { maxAgeMs: number };

/** What is sent to a locator: only fresh observations, and only cells with a full identity. */
export interface RadioQuery {
  wifi: WifiAccessPoint[];
  cells: CellTower[];
  /** Age of the oldest observation in the query, for the movement allowance. */
  maxAgeMs: number;
}

/**
 * Pluggable radio locator. Implementations return null when nothing they know is visible and
 * reject the promise only on an outage; the radio check is then skipped (missing evidence, not
 * fraud). Implementations must never log or keep the identifiers they are given.
 */
export interface RadioLocator {
  readonly provider: string;
  locate(query: RadioQuery): Promise<RadioEstimate | null>;
}

export const noRadioLocator: RadioLocator = { provider: 'none', locate: async () => null };

/** Builds the query from the evidence, or null when the section has nothing a locator can use. */
export function radioQuery(evidence: Evidence, maxObservationAgeMs: number): RadioQuery | null {
  const radio = evidence.radio;
  if (radio.status !== 'collected') return null;
  const fresh = (ageMs: number | null) => ageMs === null || ageMs <= maxObservationAgeMs;
  const wifi = radio.wifi.filter((ap) => fresh(ap.ageMs));
  const cells = radio.cells.filter((c) => fresh(c.ageMs) && c.mcc !== null && c.mnc !== null && c.areaCode !== null && c.cellId !== null);
  if (wifi.length === 0 && cells.length === 0) return null;
  const maxAgeMs = Math.max(0, ...wifi.map((ap) => ap.ageMs ?? 0), ...cells.map((c) => c.ageMs ?? 0));
  return { wifi, cells, maxAgeMs };
}

export function cellKey(c: { mcc: string | null; mnc: string | null; areaCode: number | null; cellId: number | null }): string {
  return `${c.mcc}-${c.mnc}-${c.areaCode}-${c.cellId}`;
}

interface KnownTransmitter { latitude: number; longitude: number; accuracyM: number }

export interface StaticWifiEntry extends KnownTransmitter { bssid: string }
export interface StaticCellEntry extends KnownTransmitter { mcc: string; mnc: string; areaCode: number; cellId: number }

/**
 * A table from config: the operator's own sites (the access points in a warehouse, a store, a
 * depot), and fixtures for development and tests. Wi-Fi wins over cells when both match.
 */
export class StaticRadioLocator implements RadioLocator {
  readonly provider = 'static';
  readonly #wifi: Map<string, KnownTransmitter>;
  readonly #cells: Map<string, KnownTransmitter>;

  constructor(table: { wifi: StaticWifiEntry[]; cells: StaticCellEntry[] }) {
    this.#wifi = new Map(table.wifi.map(({ bssid, ...at }) => [bssid.toLowerCase(), at]));
    this.#cells = new Map(table.cells.map(({ mcc, mnc, areaCode, cellId, ...at }) => [cellKey({ mcc, mnc, areaCode, cellId }), at]));
  }

  async locate(query: RadioQuery): Promise<RadioEstimate | null> {
    const wifi = query.wifi.flatMap((ap) => this.#wifi.get(ap.bssid) ?? []);
    const cells = query.cells.flatMap((c) => this.#cells.get(cellKey(c)) ?? []);
    if (wifi.length > 0) return { ...combine(wifi), source: 'wifi', matchedWifi: wifi.length, matchedCells: cells.length };
    if (cells.length > 0) return { ...combine(cells), source: 'cell', matchedWifi: 0, matchedCells: cells.length };
    return null;
  }
}

/**
 * Centroid of the matches, weighted by 1/accuracy². The radius covers every match's own circle,
 * so matches that disagree (a router that moved house) widen the estimate instead of pulling it
 * somewhere wrong with false confidence.
 */
function combine(points: KnownTransmitter[]): KnownTransmitter {
  let w = 0, lat = 0, lon = 0;
  for (const p of points) {
    const pw = 1 / Math.max(p.accuracyM, 1) ** 2;
    w += pw;
    lat += p.latitude * pw;
    lon += p.longitude * pw;
  }
  const centre = { latitude: lat / w, longitude: lon / w };
  const accuracyM = Math.max(...points.map((p) => haversineMeters(centre.latitude, centre.longitude, p.latitude, p.longitude) + p.accuracyM));
  return { ...centre, accuracyM };
}

const GOOGLE_ENDPOINT = 'https://www.googleapis.com/geolocation/v1/geolocate';
const GOOGLE_RADIO: Partial<Record<CellType, string>> = { gsm: 'gsm', wcdma: 'wcdma', lte: 'lte', nr: 'nr' };

/**
 * Google Geolocation API. Sends BSSIDs and cell identities (never SSIDs) to Google, so it is a
 * processor of that data (docs/privacy.md). `considerIp: false` is essential: otherwise Google
 * falls back to the address of this server. The key goes in a header, not in the URL, so it stays
 * out of proxy logs.
 */
export class GoogleRadioLocator implements RadioLocator {
  readonly provider = 'google';
  readonly #apiKey: string;
  readonly #timeoutMs: number;
  readonly #endpoint: string;
  readonly #fetch: typeof fetch;

  constructor(options: { apiKey: string; timeoutMs: number; endpoint?: string; fetch?: typeof fetch }) {
    this.#apiKey = options.apiKey;
    this.#timeoutMs = options.timeoutMs;
    this.#endpoint = options.endpoint ?? GOOGLE_ENDPOINT;
    this.#fetch = options.fetch ?? fetch;
  }

  async locate(query: RadioQuery): Promise<RadioEstimate | null> {
    // Google needs two access points before it uses Wi-Fi at all (a privacy rule of theirs).
    const wifi = query.wifi.length >= 2 ? query.wifi : [];
    const cells = query.cells.filter((c) => GOOGLE_RADIO[c.type] !== undefined);
    if (wifi.length === 0 && cells.length === 0) return null;
    const body = {
      considerIp: false,
      ...(cells[0] ? { radioType: GOOGLE_RADIO[cells[0].type] } : {}),
      wifiAccessPoints: wifi.map((ap) => ({
        macAddress: ap.bssid,
        ...(ap.rssiDbm !== null ? { signalStrength: ap.rssiDbm } : {}),
        ...(ap.ageMs !== null ? { age: ap.ageMs } : {}),
        ...(ap.frequencyMhz !== null && channelOf(ap.frequencyMhz) !== null ? { channel: channelOf(ap.frequencyMhz) } : {}),
      })),
      cellTowers: cells.map((c) => ({
        cellId: c.cellId,
        locationAreaCode: c.areaCode,
        mobileCountryCode: Number(c.mcc),
        mobileNetworkCode: Number(c.mnc),
        radioType: GOOGLE_RADIO[c.type],
        ...(c.signalDbm !== null ? { signalStrength: c.signalDbm } : {}),
        ...(c.timingAdvance !== null ? { timingAdvance: c.timingAdvance } : {}),
        ...(c.ageMs !== null ? { age: c.ageMs } : {}),
      })),
    };
    const response = await this.#fetch(this.#endpoint, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-goog-api-key': this.#apiKey },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(this.#timeoutMs),
    });
    if (response.status === 404) return null; // notFound: nothing it knows is visible
    if (!response.ok) throw new Error(`google geolocation: HTTP ${response.status}`);
    const json = await response.json() as { location?: { lat?: unknown; lng?: unknown }; accuracy?: unknown };
    const lat = json.location?.lat, lng = json.location?.lng, accuracy = json.accuracy;
    if (typeof lat !== 'number' || typeof lng !== 'number' || typeof accuracy !== 'number' ||
        !Number.isFinite(lat) || !Number.isFinite(lng) || !(accuracy > 0) || Math.abs(lat) > 90 || Math.abs(lng) > 180) {
      throw new Error('google geolocation: malformed response');
    }
    // Google does not say which signals it used; a Wi-Fi-grade radius means Wi-Fi did.
    const source = wifi.length > 0 && accuracy <= 250 ? 'wifi' : 'cell';
    return { latitude: lat, longitude: lng, accuracyM: accuracy, source, matchedWifi: source === 'wifi' ? wifi.length : 0, matchedCells: cells.length };
  }
}

/** IEEE 802.11 channel number from a centre frequency, or null outside the 2.4/5/6 GHz bands. */
export function channelOf(frequencyMhz: number): number | null {
  if (frequencyMhz === 2484) return 14;
  if (frequencyMhz >= 2412 && frequencyMhz <= 2472) return (frequencyMhz - 2407) / 5;
  if (frequencyMhz >= 5160 && frequencyMhz <= 5885) return (frequencyMhz - 5000) / 5;
  if (frequencyMhz >= 5955 && frequencyMhz <= 7115) return (frequencyMhz - 5950) / 5;
  return null;
}
