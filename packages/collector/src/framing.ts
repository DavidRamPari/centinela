/**
 * Syslog over a stream (RFC 6587): a frame is either octet-counted, `LEN SP MSG` with LEN
 * the length of MSG in bytes, or a message ended by LF (non-transparent framing). Senders
 * may mix both in one connection, so each frame decides by its first byte: a digit from 1
 * to 9 starts a length, anything else a line. Line ends, CR and NUL between frames are
 * skipped.
 *
 * Bounds: a length above `maxMessageBytes` or of more than six digits is a protocol error
 * and the connection is closed, since nothing after it can be trusted to be aligned. A line longer than `maxMessageBytes` keeps its first `maxMessageBytes` bytes
 * and the rest, up to the next LF, is skipped. Memory per connection never exceeds one
 * message. A length that lies cannot be detected: the frame takes that many bytes, and
 * what follows is read from there.
 */

export type FrameResult =
  { kind: 'message'; bytes: Buffer; truncated: boolean } | { kind: 'error'; reason: string };

const LF = 0x0a;
const CR = 0x0d;
const NUL = 0x00;
const SPACE = 0x20;
const isDigit = (byte: number) => byte >= 0x30 && byte <= 0x39;
const MAX_LENGTH_DIGITS = 6;

type Mode = 'start' | 'length' | 'counted' | 'line';

export class SyslogFramer {
  private mode: Mode = 'start';
  private digits = '';
  private remaining = 0;
  private chunks: Buffer[] = [];
  private held = 0;
  private truncated = false;
  private failed = false;

  constructor(private readonly maxMessageBytes: number) {}

  /** A frame has started and not ended: the connection owes the rest of it. */
  get pending(): boolean {
    return this.mode !== 'start';
  }

  /** Feed bytes; returns the frames they complete, and an error that ends the stream. */
  push(data: Buffer): FrameResult[] {
    const out: FrameResult[] = [];
    if (this.failed) return out;
    let i = 0;
    while (i < data.length) {
      const byte = data[i] ?? 0;
      switch (this.mode) {
        case 'start':
          if (byte === LF || byte === CR || byte === NUL) {
            i += 1;
          } else if (byte >= 0x31 && byte <= 0x39) {
            this.mode = 'length';
            this.digits = String.fromCharCode(byte);
            i += 1;
          } else {
            this.mode = 'line';
          }
          break;
        case 'length':
          if (isDigit(byte) && this.digits.length < MAX_LENGTH_DIGITS) {
            this.digits += String.fromCharCode(byte);
            i += 1;
          } else if (byte === SPACE) {
            const length = Number(this.digits);
            if (length > this.maxMessageBytes) {
              return this.fail(out, `frame length ${length} exceeds ${this.maxMessageBytes}`);
            }
            this.remaining = length;
            this.mode = 'counted';
            i += 1;
          } else if (isDigit(byte)) {
            return this.fail(out, 'frame length has too many digits');
          } else {
            // Digits that are not a length: the start of a line (`52: %SYS-5-...`).
            this.hold(Buffer.from(this.digits, 'latin1'));
            this.digits = '';
            this.mode = 'line';
          }
          break;
        case 'counted': {
          const take = Math.min(this.remaining, data.length - i);
          this.hold(data.subarray(i, i + take));
          this.remaining -= take;
          i += take;
          if (this.remaining === 0) out.push(this.emit());
          break;
        }
        case 'line': {
          const end = data.indexOf(LF, i);
          const stop = end === -1 ? data.length : end;
          this.hold(data.subarray(i, stop));
          i = stop;
          if (end !== -1) {
            i += 1;
            out.push(this.emit());
          }
          break;
        }
      }
    }
    return out;
  }

  /** The stream ended: a line without its LF still counts; half a counted frame does not. */
  end(): FrameResult[] {
    if (this.failed) return [];
    if (this.mode === 'line' && this.held > 0) return [this.emit()];
    if (this.mode === 'counted' || this.mode === 'length') {
      this.reset();
      return [{ kind: 'error', reason: 'stream ended inside a frame' }];
    }
    return [];
  }

  private hold(bytes: Buffer): void {
    if (bytes.length === 0) return;
    const room = this.maxMessageBytes - this.held;
    if (bytes.length > room) {
      if (room > 0) this.chunks.push(Buffer.from(bytes.subarray(0, room)));
      this.held += Math.max(room, 0);
      this.truncated = true;
      return;
    }
    // A copy: the socket may reuse the buffer it handed over.
    this.chunks.push(Buffer.from(bytes));
    this.held += bytes.length;
  }

  private emit(): FrameResult {
    let bytes = Buffer.concat(this.chunks, this.held);
    let end = bytes.length;
    while (end > 0 && (bytes[end - 1] === CR || bytes[end - 1] === NUL)) end -= 1;
    if (end !== bytes.length) bytes = bytes.subarray(0, end);
    const result: FrameResult = { kind: 'message', bytes, truncated: this.truncated };
    this.reset();
    return result;
  }

  private fail(out: FrameResult[], reason: string): FrameResult[] {
    this.reset();
    this.failed = true;
    out.push({ kind: 'error', reason });
    return out;
  }

  private reset(): void {
    this.mode = 'start';
    this.digits = '';
    this.remaining = 0;
    this.chunks = [];
    this.held = 0;
    this.truncated = false;
  }
}
