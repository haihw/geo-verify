import type { Decision, Level, Reason } from '../protocol/reasons.ts';
import type { Signal } from '../risk/context.ts';

/**
 * The learning dataset (docs/backend.md "Data for learning"): one event per decision, and the
 * outcomes customers report later. Privacy-scrubbed by construction: no coordinates finer than a
 * ~11 km cell, no IP address, no raw install ID, account handle or context, no token or evidence.
 */
export type FeatureValue = number | string | boolean | null;
export type Features = Record<string, FeatureValue>;

/**
 * Join keys for later aggregation (device farms, shared networks, location reputation). Install,
 * account and network keys are keyed HMACs scoped to the tenant, so they join a tenant's own events
 * but cannot be reversed or matched across tenants without the pseudonym key.
 */
export interface EventKeys {
  install: string | null;
  subject: string | null;
  /** The client's IPv4 /24 or IPv6 /48. */
  network: string | null;
  /** The selected fix rounded to 0.1° (~11 km), e.g. `21.0,105.8`. */
  cell: string | null;
}

/** What a shadow model would have decided. Never shown to anyone but the operator. */
export interface ShadowResult {
  model: string;
  /** 0–100; null when the model failed. */
  score: number | null;
  decision: Decision | null;
  error?: string;
}

export interface VerificationEvent {
  type: 'verification';
  v: 1;
  /** The verification ID (`ver_…`), which is also the decision token's `jti`. */
  id: string;
  tenant: string;
  /** Server time of the decision, ms. */
  at: number;
  platform: string;
  app: string;
  level: Level | null;
  decision: Decision;
  reasons: Reason[];
  assurance: 'attested' | 'unattested';
  score: number | null;
  /** Triggered rules with their details (distances, speeds, accuracies: never coordinates). */
  signals: Signal[];
  /** Empty when the request was refused before its evidence was read. */
  features: Features;
  keys: EventKeys;
  shadow: ShadowResult[];
}

export const OUTCOME_LABELS = ['fraud', 'legitimate'] as const;
export const OUTCOME_CATEGORIES = ['location_spoofing', 'account_sharing', 'device_farm', 'payment_fraud', 'promo_abuse', 'other'] as const;
export const OUTCOME_SOURCES = ['manual_review', 'chargeback', 'user_report', 'automated_rule', 'other'] as const;
export type OutcomeLabel = (typeof OUTCOME_LABELS)[number];
export type OutcomeCategory = (typeof OUTCOME_CATEGORIES)[number];
export type OutcomeSource = (typeof OUTCOME_SOURCES)[number];

/** What the customer later learned about a verification. The latest one received wins. */
export interface OutcomeEvent {
  type: 'outcome';
  v: 1;
  verification: string;
  tenant: string;
  label: OutcomeLabel;
  /** Only for `fraud`. */
  category: OutcomeCategory | null;
  source: OutcomeSource;
  /** When the customer learned it (their claim), ms. */
  observedAt: number;
  /** When we received it, ms. */
  receivedAt: number;
}

export type StoredEvent = VerificationEvent | OutcomeEvent;
