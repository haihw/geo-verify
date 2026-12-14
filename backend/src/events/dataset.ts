import type { Decision } from '../protocol/reasons.ts';
import type { FeatureValue, OutcomeEvent, StoredEvent, VerificationEvent } from './model.ts';

/**
 * Turns stored events into a training table: one row per verification, joined with the latest
 * outcome its tenant reported, and scores the live rules and each shadow model against those labels.
 */
export interface DatasetOptions {
  tenant?: string;
  sinceMs?: number;
  labelledOnly?: boolean;
}

export type Cell = string | number | boolean | null;
export interface DatasetRow {
  event: VerificationEvent;
  outcome: OutcomeEvent | null;
  /** Flat columns, see `columnsOf`. */
  cells: Record<string, Cell>;
}

const ruleColumn = (rule: string) => `r_${rule.replace(/\./g, '__')}`;

export function buildDataset(events: Iterable<StoredEvent>, options: DatasetOptions = {}): DatasetRow[] {
  const verifications = new Map<string, VerificationEvent>();
  const outcomes = new Map<string, OutcomeEvent>();
  for (const e of events) {
    if (options.tenant !== undefined && e.tenant !== options.tenant) continue;
    if (e.type === 'verification') {
      if (options.sinceMs === undefined || e.at >= options.sinceMs) verifications.set(e.id, e);
    } else {
      const prior = outcomes.get(e.verification);
      if (!prior || e.receivedAt >= prior.receivedAt) outcomes.set(e.verification, e);
    }
  }
  const rows: DatasetRow[] = [];
  for (const event of verifications.values()) {
    const found = outcomes.get(event.id);
    const outcome = found && found.tenant === event.tenant ? found : null;
    if (options.labelledOnly && !outcome) continue;
    const cells: Record<string, Cell> = {
      id: event.id,
      tenant: event.tenant,
      at: new Date(event.at).toISOString(),
      platform: event.platform,
      app: event.app,
      level: event.level,
      decision: event.decision,
      score: event.score,
      assurance: event.assurance,
      reasons: event.reasons.join('|'),
      key_install: event.keys.install,
      key_subject: event.keys.subject,
      key_network: event.keys.network,
      key_cell: event.keys.cell,
      label: outcome ? (outcome.label === 'fraud' ? 1 : 0) : null,
      label_category: outcome?.category ?? null,
      label_source: outcome?.source ?? null,
      label_observed_at: outcome ? new Date(outcome.observedAt).toISOString() : null,
    };
    for (const s of event.signals) cells[ruleColumn(s.rule)] = 1;
    for (const [name, value] of Object.entries(event.features)) cells[`f_${name}`] = value as FeatureValue;
    for (const r of event.shadow) {
      cells[`shadow_${r.model}_score`] = r.score;
      cells[`shadow_${r.model}_decision`] = r.decision;
    }
    rows.push({ event, outcome, cells });
  }
  return rows.sort((a, b) => a.event.at - b.event.at);
}

/** Every column any row has, in a stable order: identity, label, rules (0 when absent), features, shadow. */
export function columnsOf(rows: readonly DatasetRow[]): string[] {
  const head = ['id', 'tenant', 'at', 'platform', 'app', 'level', 'decision', 'score', 'assurance', 'reasons',
    'key_install', 'key_subject', 'key_network', 'key_cell', 'label', 'label_category', 'label_source', 'label_observed_at'];
  const seen = new Set<string>();
  for (const r of rows) for (const c of Object.keys(r.cells)) seen.add(c);
  const group = (prefix: string) => [...seen].filter((c) => c.startsWith(prefix)).sort();
  return [...head, ...group('r_'), ...group('f_'), ...group('shadow_')];
}

/** A cell for a column; rule columns a row lacks are 0 (the rule did not fire). */
export function cellOf(row: DatasetRow, column: string): Cell {
  const v = row.cells[column];
  if (v === undefined) return column.startsWith('r_') ? 0 : null;
  return v;
}

export function toCsv(rows: readonly DatasetRow[], columns = columnsOf(rows)): string {
  const quote = (v: Cell) => {
    if (v === null) return '';
    // Some string features (device model, app and SDK versions) come straight from client evidence.
    // A cell starting with = + - @ tab or CR runs as a formula in Excel, LibreOffice and Google
    // Sheets (OWASP "CSV injection"): prefix it with ' so it stays text. Numbers are left alone.
    const text = typeof v === 'string' && /^[=+\-@\t\r]/.test(v) ? `'${v}` : String(v);
    return /[",\n\r']/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
  };
  return [columns.join(','), ...rows.map((r) => columns.map((c) => quote(cellOf(r, c))).join(','))].join('\n') + '\n';
}

export interface Evaluation {
  /** `live` (the rules that decided) or a shadow model ID. */
  model: string;
  labelled: number;
  truePositives: number;
  falsePositives: number;
  falseNegatives: number;
  trueNegatives: number;
  /** null when undefined (nothing flagged, no fraud, no legitimate rows). */
  precision: number | null;
  recall: number | null;
  falsePositiveRate: number | null;
}

/** SUSPICIOUS and REJECTED count as "flagged"; VERIFIED and UNABLE_TO_VERIFY do not. */
const flagged = (d: Decision | null) => d === 'REJECTED' || d === 'SUSPICIOUS';

/** How well the live decision and each shadow model separate fraud from legitimate, on labelled rows. */
export function evaluate(rows: readonly DatasetRow[]): Evaluation[] {
  const labelled = rows.filter((r) => r.outcome);
  const models = new Set<string>();
  for (const r of labelled) for (const s of r.event.shadow) models.add(s.model);
  const decide: [string, (r: DatasetRow) => Decision | null | undefined][] = [
    ['live', (r) => r.event.decision],
    ...[...models].sort().map((m): [string, (r: DatasetRow) => Decision | null | undefined] => [m, (r) => r.event.shadow.find((s) => s.model === m)?.decision]),
  ];
  return decide.map(([model, decisionOf]) => {
    let tp = 0, fp = 0, fn = 0, tn = 0;
    for (const r of labelled) {
      const d = decisionOf(r);
      if (d === undefined || d === null) continue; // the model did not run, or failed, on this row
      const fraud = r.outcome!.label === 'fraud';
      if (flagged(d)) fraud ? tp++ : fp++;
      else fraud ? fn++ : tn++;
    }
    const ratio = (a: number, b: number) => (b === 0 ? null : Math.round((a / b) * 1000) / 1000);
    return {
      model, labelled: tp + fp + fn + tn, truePositives: tp, falsePositives: fp, falseNegatives: fn, trueNegatives: tn,
      precision: ratio(tp, tp + fp), recall: ratio(tp, tp + fn), falsePositiveRate: ratio(fp, fp + tn),
    };
  });
}
