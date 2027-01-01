import { CIRCUITS, CIRCUIT_IDS, type CircuitId } from '../gmw/circuit';
import { h, select } from './dom';

/** A long hex value shortened for tables: first 12 and last 4 digits. */
export const short = (hex: string): string => (hex.length <= 18 ? hex : `${hex.slice(0, 12)}…${hex.slice(-4)}`);
export const bits = (v: number, n: number): string => v.toString(2).padStart(n, '0');

/** What a circuit's output means, in words. */
export function outputWords(id: CircuitId, v: number | null): string {
  if (v === null) return 'no output';
  if (id === 'add4') return String(v);
  return v ? 'yes (1)' : 'no (0)';
}

export function circuitSelect(idAttr: string, value: CircuitId): HTMLSelectElement {
  return select(idAttr, CIRCUIT_IDS.map((id): [string, string] => [id, CIRCUITS[id].name]), value);
}

/** A share bit in a table cell. */
export const bitCell = (v: number | null, cls = ''): HTMLElement => h('td', { class: `num bit ${cls}`.trim() }, v === null ? '–' : String(v));
