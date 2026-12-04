/**
 * RFC 6587 framing (PLAN S16 acceptance): octet counting, line feeds, both in one
 * connection, a frame cut in two packets, a length that lies, binary noise; and what the
 * collector accepts as a message.
 */
import { randomBytes } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { SyslogFramer, type FrameResult } from '../src/framing.js';
import { readMessage } from '../src/message.js';

const MAX = 1024;

function frames(chunks: Array<string | Buffer>, max = MAX): FrameResult[] {
  const framer = new SyslogFramer(max);
  const out: FrameResult[] = [];
  for (const chunk of chunks) out.push(...framer.push(Buffer.from(chunk)));
  out.push(...framer.end());
  return out;
}

const texts = (results: FrameResult[]) =>
  results.map((r) => (r.kind === 'message' ? r.bytes.toString('utf8') : `error: ${r.reason}`));

describe('framing', () => {
  it('reads octet-counted frames, counting bytes, not characters', () => {
    const accented = '<13>1 - h app - - - café ñandú';
    const len = Buffer.byteLength(accented);
    expect(len).toBeGreaterThan(accented.length);
    expect(texts(frames([`${len} ${accented}${octets('<13>second')}`]))).toEqual([
      accented,
      '<13>second',
    ]);
  });

  it('reads frames ended by LF, with CR, NUL and empty lines between them', () => {
    expect(texts(frames(['<13>one\r\n\n<13>two\n\u0000<13>three\n']))).toEqual([
      '<13>one',
      '<13>two',
      '<13>three',
    ]);
  });

  it('reads both framings in one connection', () => {
    const stream = `${octets('<13>first')}<13>second\n${octets('<13>third!')}<13>fourth\n`;
    expect(texts(frames([stream]))).toEqual([
      '<13>first',
      '<13>second',
      '<13>third!',
      '<13>fourth',
    ]);
  });

  it('reads a frame cut anywhere in two packets, the same as whole', () => {
    const stream = `${octets('<13>1 2026-10-21T14:03:12Z h app 1 - - cut me')}<13>line two\n`;
    const whole = texts(frames([stream]));
    for (let cut = 1; cut < stream.length; cut += 1) {
      expect(texts(frames([stream.slice(0, cut), stream.slice(cut)]))).toEqual(whole);
    }
  });

  it('takes as many bytes as a lying length says, and stays within bounds', () => {
    // Says 20, sends 9: the frame swallows the start of the next one.
    expect(texts(frames(['20 <13>short<13>next frame\n']))).toEqual([
      '<13>short<13>next fr',
      'ame',
    ]);
    // Says more than ever arrives: the connection ends inside the frame.
    expect(texts(frames(['500 <13>never finished']))).toEqual([
      'error: stream ended inside a frame',
    ]);
    // Says more than a message may hold: a protocol error, nothing after it is read.
    expect(texts(frames([`${MAX + 1} <13>x\n<13>after\n`]))).toEqual([
      `error: frame length ${MAX + 1} exceeds ${MAX}`,
    ]);
    expect(texts(frames(['1234567 <13>x']))).toEqual(['error: frame length has too many digits']);
  });

  it('reads digits that are not a length as the start of a line', () => {
    expect(texts(frames(['52: %SYS-5-CONFIG_I: Configured\n']))).toEqual([
      '52: %SYS-5-CONFIG_I: Configured',
    ]);
  });

  it('cuts a long line to the limit and skips the rest of it', () => {
    const results = frames([`<13>${'a'.repeat(MAX * 3)}\n<13>next\n`]);
    expect(results).toHaveLength(2);
    const [long, next] = results;
    expect(long).toMatchObject({ kind: 'message', truncated: true });
    if (long?.kind === 'message') expect(long.bytes.length).toBe(MAX);
    expect(next).toMatchObject({ kind: 'message', truncated: false });
  });

  it('never holds more than one message, whatever the noise', () => {
    for (let seed = 0; seed < 50; seed += 1) {
      const framer = new SyslogFramer(MAX);
      for (let i = 0; i < 20; i += 1) {
        for (const result of framer.push(randomBytes(4096))) {
          if (result.kind === 'message') expect(result.bytes.length).toBeLessThanOrEqual(MAX);
        }
      }
    }
  });

  it('says when a frame is half read', () => {
    const framer = new SyslogFramer(MAX);
    framer.push(Buffer.from('30 <13>'));
    expect(framer.pending).toBe(true);
    framer.push(Buffer.from('a'.repeat(26)));
    expect(framer.pending).toBe(false);
  });
});

describe('message', () => {
  it('accepts priorities from 0 to 191 and trims line ends', () => {
    expect(readMessage(Buffer.from('<0>x\r\n'))).toBe('<0>x');
    expect(readMessage(Buffer.from('<191>x'))).toBe('<191>x');
  });

  it('drops what is not syslog', () => {
    expect(readMessage(Buffer.from('<192>x'))).toBeUndefined();
    expect(readMessage(Buffer.from('no priority'))).toBeUndefined();
    expect(readMessage(Buffer.from([0x16, 0x03, 0x01, 0x02, 0x00]))).toBeUndefined();
    expect(readMessage(Buffer.from('<1a>x'))).toBeUndefined();
  });

  it('replaces invalid UTF-8 instead of failing', () => {
    expect(readMessage(Buffer.from([0x3c, 0x31, 0x33, 0x3e, 0xff, 0x41]))).toBe('<13>�A');
  });
});

function octets(message: string): string {
  return `${Buffer.byteLength(message)} ${message}`;
}
