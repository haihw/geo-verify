// Exports the learning dataset: verification events joined with the outcomes customers reported,
// one row per verification, and prints how the live rules and each shadow model score against the labels.
// Usage: npm run export-dataset -- --dir var/events [--out dataset.csv] [--format csv|jsonl]
//          [--tenant <id>] [--since 2026-11-01] [--labelled-only]
import { writeFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { buildDataset, columnsOf, evaluate, toCsv } from '../src/events/dataset.ts';
import type { StoredEvent } from '../src/events/model.ts';
import { readEventFiles } from '../src/events/store.ts';

const { values } = parseArgs({
  options: {
    dir: { type: 'string' },
    out: { type: 'string' },
    format: { type: 'string', default: 'csv' },
    tenant: { type: 'string' },
    since: { type: 'string' },
    'labelled-only': { type: 'boolean', default: false },
  },
});
const sinceMs = values.since ? Date.parse(values.since) : undefined;
if (!values.dir || (values.format !== 'csv' && values.format !== 'jsonl') || (sinceMs !== undefined && Number.isNaN(sinceMs))) {
  console.error('usage: npm run export-dataset -- --dir <events directory> [--out file] [--format csv|jsonl] [--tenant id] [--since YYYY-MM-DD] [--labelled-only]');
  process.exit(2);
}

const events: StoredEvent[] = [];
let skipped = 0;
for await (const e of readEventFiles(values.dir, { onSkip: () => skipped++ })) events.push(e);
const rows = buildDataset(events, { tenant: values.tenant, sinceMs, labelledOnly: values['labelled-only'] });

const output = values.format === 'csv'
  ? toCsv(rows)
  : rows.map((r) => JSON.stringify({ ...r.event, outcome: r.outcome })).join('\n') + (rows.length > 0 ? '\n' : '');
if (values.out) writeFileSync(values.out, output, { mode: 0o600 });
else process.stdout.write(output);

// The summary goes to stderr so stdout stays a clean file.
const labelled = rows.filter((r) => r.outcome);
const fraud = labelled.filter((r) => r.outcome!.label === 'fraud').length;
console.error(`${rows.length} rows (${columnsOf(rows).length} columns), ${labelled.length} labelled: ${fraud} fraud, ${labelled.length - fraud} legitimate${skipped ? `; ${skipped} unreadable lines skipped` : ''}`);
if (labelled.length > 0) {
  console.error('\nflagged = SUSPICIOUS or REJECTED, on labelled rows');
  console.error('model'.padEnd(28) + 'rows'.padStart(6) + 'TP'.padStart(6) + 'FP'.padStart(6) + 'FN'.padStart(6) + 'TN'.padStart(6) + '  precision  recall  FP rate');
  const pct = (v: number | null) => (v === null ? '—' : `${(v * 100).toFixed(1)}%`);
  for (const e of evaluate(rows)) {
    console.error(
      e.model.padEnd(28) + String(e.labelled).padStart(6) + String(e.truePositives).padStart(6) + String(e.falsePositives).padStart(6) +
      String(e.falseNegatives).padStart(6) + String(e.trueNegatives).padStart(6) +
      pct(e.precision).padStart(11) + pct(e.recall).padStart(8) + pct(e.falsePositiveRate).padStart(9),
    );
  }
}
