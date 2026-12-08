/**
 * Finding the records Microsoft's feed repeats (S17-R15): a record is known by its `Id`
 * when that is a GUID, as the schema says it is, and by nothing else.
 */
import { describe, expect, it } from 'vitest';
import { recordKey, recordKeys, withoutRepeats } from '../../src/connectors/m365/repeats.js';

const A = '0f1e2d3c-4b5a-4687-9a0b-00000000000a';
const B = '0f1e2d3c-4b5a-4687-9a0b-00000000000b';
const record = (id: unknown, extra: Record<string, unknown> = {}) => ({
  CreationTime: '2026-12-07T10:00:00',
  Id: id,
  Operation: 'UserLoggedIn',
  ...extra,
});

describe('recordKey', () => {
  it('is the GUID in lower case, whatever its case and the spaces around it', () => {
    expect(recordKey(record(A))).toBe(A);
    expect(recordKey(record(A.toUpperCase()))).toBe(A);
    expect(recordKey(record(`  ${A}\n`))).toBe(A);
  });

  it.each([
    ['text that is not a GUID', 'deep-1'],
    ['a GUID in braces', `{${A}}`],
    ['a GUID without hyphens', A.replaceAll('-', '')],
    ['a GUID with more after it', `${A}0`],
    ['a GUID with a line after it', `${A}\n${B}`],
    ['a GUID with a NUL in it', `${A.slice(0, 8)}\u0000${A.slice(9)}`],
    ['a letter outside hexadecimal', A.replace('f', 'g')],
    ['full-width digits', A.replace('0', '０')],
    ['an empty text', ''],
    ['a number', 7],
    ['nothing', undefined],
    ['null', null],
    ['an object', { toString: () => A }],
    ['a list', [A]],
  ])('is undefined for %s', (_name, id) => {
    expect(recordKey(record(id))).toBeUndefined();
  });
});

describe('recordKeys', () => {
  it('gives each key once and leaves out records without one', () => {
    expect(recordKeys([record(A), record('x'), record(B), record(A.toUpperCase())])).toEqual([
      A,
      B,
    ]);
    expect(recordKeys([])).toEqual([]);
  });
});

describe('withoutRepeats', () => {
  it('keeps the first of each record, in the order they came', () => {
    const first = record(A, { n: 1 });
    const other = record(B, { n: 2 });
    const again = record(A.toUpperCase(), { n: 3 });
    expect(withoutRepeats([first, other, again], new Set())).toEqual({
      records: [first, other],
      keys: [A, B],
      repeats: 1,
    });
  });

  it('leaves out what was stored before', () => {
    const fresh = record(B);
    expect(withoutRepeats([record(A), fresh], new Set([A]))).toEqual({
      records: [fresh],
      keys: [B],
      repeats: 1,
    });
    expect(withoutRepeats([record(A), record(A)], new Set([A]))).toEqual({
      records: [],
      keys: [],
      repeats: 2,
    });
  });

  it('keeps every record whose id is not a GUID, however often it comes', () => {
    const twice = [record('same'), record('same'), record(undefined), record(undefined)];
    expect(withoutRepeats(twice, new Set(['same']))).toEqual({
      records: twice,
      keys: [],
      repeats: 0,
    });
  });

  it('does not change what it is given', () => {
    const given = [record(A), record(A)];
    const copy = structuredClone(given);
    withoutRepeats(given, new Set());
    expect(given).toEqual(copy);
  });
});
