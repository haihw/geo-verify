/**
 * Structured logging. Callers pass decision metadata only: never raw evidence, coordinates, IP
 * addresses, tokens or keys (AGENT.md §10, §13).
 */
export type LogFields = Record<string, string | number | boolean | null | string[]>;

export interface Logger {
  info(event: string, fields?: LogFields): void;
  warn(event: string, fields?: LogFields): void;
  error(event: string, fields?: LogFields): void;
}

export function jsonLogger(write: (line: string) => void = (l) => process.stdout.write(l)): Logger {
  const emit = (level: string) => (event: string, fields: LogFields = {}) =>
    write(`${JSON.stringify({ ts: new Date().toISOString(), level, event, ...fields })}\n`);
  return { info: emit('info'), warn: emit('warn'), error: emit('error') };
}

export const silentLogger: Logger = { info: () => {}, warn: () => {}, error: () => {} };
