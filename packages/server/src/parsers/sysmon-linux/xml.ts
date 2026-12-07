/**
 * A reader for the one XML schema Sysmon for Linux writes (ARCHITECTURE §4.7), not a
 * general XML parser. Sysmon formats each event with pugixml (`outputxml.cpp`, raw output
 * without a declaration) and sends it to syslog:
 *
 *   <Event><System><Provider Name="Linux-Sysmon" Guid="{...}"/><EventID>1</EventID>...
 *   <Computer>host01</Computer>...</System><EventData><Data Name="UtcTime">...</Data>...
 *   </EventData></Event>
 *
 * What it accepts, and nothing else:
 *
 * - one root element, `Event`, holding one `System` and at most one `EventData`;
 * - in `System`, elements with attributes and text and no children: it keeps `Provider`'s
 *   `Name`, `EventID`, `TimeCreated`'s `SystemTime`, `Channel` and `Computer`, and skips
 *   the others; in `EventData`, only `Data` elements, kept as `Name` and text, in order;
 * - at most three levels, `MAX_XML_ELEMENTS` elements, `MAX_XML_ATTRIBUTES` attributes per
 *   element of at most `MAX_XML_ATTRIBUTE_LENGTH` characters, names of at most 64 ASCII
 *   characters, whitespace between elements;
 * - the five predefined entities and character references, which pugixml writes for `&`,
 *   `<`, `>`, `"` and control characters. A reference to NUL, a surrogate or a code point
 *   past Unicode is rejected.
 *
 * Rejected: a DOCTYPE, any other entity (so nothing is ever expanded or fetched), comments,
 * CDATA, processing instructions (the XML declaration included), a fourth level, text where
 * the schema has elements, input that ends early (a line rsyslog cut at its message size)
 * and anything after the event. Reasons are fixed strings and never quote the input.
 *
 * The reader makes one pass with an index, so its work is linear in the input, which it
 * refuses past `MAX_XML_LENGTH` before reading anything; the only patterns it applies are
 * anchored checks of a reference's digits and of `EventID`. Nothing it reads is evaluated,
 * fetched or used as a pattern.
 */
import { MAX_LINE_LENGTH } from '../common.js';

/** Longest input read: the longest line a parser looks at. */
export const MAX_XML_LENGTH = MAX_LINE_LENGTH;
/** `Event` → `System` or `EventData` → their children. */
export const MAX_XML_DEPTH = 3;
/** Sysmon events have about 40 elements; EventData holds at most 30 Data elements. */
export const MAX_XML_ELEMENTS = 320;
/** pugixml writes at most two attributes per element (`Provider`, `Execution`). */
export const MAX_XML_ATTRIBUTES = 8;
export const MAX_XML_ATTRIBUTE_LENGTH = 1_024;
export const MAX_XML_NAME_LENGTH = 64;

export interface SysmonXmlEvent {
  eventId: number;
  /** `Provider`'s `Name`: `Linux-Sysmon`. */
  provider: string | undefined;
  /** `Linux-Sysmon/Operational`. */
  channel: string | undefined;
  /** The host name Sysmon read with `gethostname()`. */
  computer: string | undefined;
  /** `TimeCreated`'s `SystemTime`: when Sysmon wrote the event. */
  systemTime: string | undefined;
  /** `Data` elements in document order: `Name` and decoded text. */
  data: Array<[name: string, value: string]>;
}

export type SysmonXmlResult = { ok: true; event: SysmonXmlEvent } | { ok: false; reason: string };

const PREFIX = 'invalid Sysmon XML: ';

class XmlError extends Error {
  constructor(readonly reason: string) {
    super(reason);
  }
}

function fail(reason: string): never {
  throw new XmlError(`${PREFIX}${reason}`);
}

const LT = 0x3c; // <
const GT = 0x3e; // >
const AMP = 0x26; // &
const SLASH = 0x2f; // /
const EQUALS = 0x3d; // =
const QUOTE = 0x22; // "
const APOSTROPHE = 0x27; // '
const BANG = 0x21; // !
const QUESTION = 0x3f; // ?
const SEMICOLON = 0x3b; // ;
const HASH = 0x23; // #

function isSpace(c: number): boolean {
  return c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d;
}

function isNameStart(c: number): boolean {
  return (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a) || c === 0x5f;
}

function isNameChar(c: number): boolean {
  return (
    isNameStart(c) || (c >= 0x30 && c <= 0x39) || c === 0x2d || c === 0x2e || c === 0x3a // - . :
  );
}

/** The predefined entities. A `Map`, because the key is the input's own text. */
const ENTITIES: ReadonlyMap<string, string> = new Map([
  ['amp', '&'],
  ['lt', '<'],
  ['gt', '>'],
  ['quot', '"'],
  ['apos', "'"],
]);

/** `&#x10FFFF;` is the longest reference: nine characters after the ampersand. */
const MAX_REFERENCE_LENGTH = 10;

interface StartTag {
  name: string;
  attributes: Map<string, string>;
  selfClosing: boolean;
}

class Reader {
  private pos = 0;
  private elements = 0;

  constructor(private readonly text: string) {}

  private code(): number {
    if (this.pos >= this.text.length) fail('unterminated');
    return this.text.charCodeAt(this.pos);
  }

  private skipSpace(): void {
    while (this.pos < this.text.length && isSpace(this.text.charCodeAt(this.pos))) this.pos += 1;
  }

  private name(): string {
    const start = this.pos;
    if (!isNameStart(this.code())) fail('invalid name');
    this.pos += 1;
    while (isNameChar(this.code())) {
      this.pos += 1;
      if (this.pos - start > MAX_XML_NAME_LENGTH) fail('invalid name');
    }
    return this.text.slice(start, this.pos);
  }

  /** At `&`: one predefined entity or character reference, decoded. */
  private reference(): string {
    const start = this.pos + 1;
    const limit = Math.min(this.text.length, start + MAX_REFERENCE_LENGTH);
    let end = start;
    while (end < limit && this.text.charCodeAt(end) !== SEMICOLON) end += 1;
    if (end >= this.text.length) fail('unterminated');
    if (end === limit) fail('invalid reference');
    const body = this.text.slice(start, end);
    this.pos = end + 1;
    if (body.charCodeAt(0) !== HASH) {
      const entity = ENTITIES.get(body);
      if (entity === undefined) fail('entity not allowed');
      return entity;
    }
    const hex = body.charCodeAt(1) === 0x78; // x
    const digits = body.slice(hex ? 2 : 1);
    const valid = hex ? /^[0-9A-Fa-f]{1,6}$/.test(digits) : /^[0-9]{1,7}$/.test(digits);
    if (!valid) fail('invalid character reference');
    const point = Number.parseInt(digits, hex ? 16 : 10);
    if (point === 0 || point > 0x10ffff || (point >= 0xd800 && point <= 0xdfff)) {
      fail('invalid character reference');
    }
    return String.fromCodePoint(point);
  }

  /** At a quote: the attribute value, decoded. */
  private attributeValue(): string {
    const quote = this.code();
    if (quote !== QUOTE && quote !== APOSTROPHE) fail('invalid attribute');
    this.pos += 1;
    let value = '';
    let runStart = this.pos;
    for (;;) {
      const c = this.code();
      if (c === quote) break;
      if (c === LT) fail('invalid attribute value');
      if (c === AMP) {
        value += this.text.slice(runStart, this.pos) + this.reference();
        runStart = this.pos;
      } else {
        this.pos += 1;
      }
      if (value.length + (this.pos - runStart) > MAX_XML_ATTRIBUTE_LENGTH) {
        fail('attribute too long');
      }
    }
    value += this.text.slice(runStart, this.pos);
    this.pos += 1;
    return value;
  }

  /** At `<`, before a name: the start tag. `<!` and `<?` are refused here. */
  private startTag(depth: number): StartTag {
    this.pos += 1;
    const c = this.code();
    if (c === BANG) this.markup();
    if (c === QUESTION) fail('processing instruction not allowed');
    if (depth > MAX_XML_DEPTH) fail('too deeply nested');
    this.elements += 1;
    if (this.elements > MAX_XML_ELEMENTS) fail('too many elements');
    const name = this.name();
    const attributes = new Map<string, string>();
    for (;;) {
      const hadSpace = isSpace(this.code());
      this.skipSpace();
      const next = this.code();
      if (next === GT) {
        this.pos += 1;
        return { name, attributes, selfClosing: false };
      }
      if (next === SLASH) {
        this.pos += 1;
        if (this.code() !== GT) fail('invalid start tag');
        this.pos += 1;
        return { name, attributes, selfClosing: true };
      }
      if (!hadSpace) fail('invalid start tag');
      if (attributes.size >= MAX_XML_ATTRIBUTES) fail('too many attributes');
      const attribute = this.name();
      this.skipSpace();
      if (this.code() !== EQUALS) fail('invalid attribute');
      this.pos += 1;
      this.skipSpace();
      const value = this.attributeValue();
      if (attributes.has(attribute)) fail('duplicate attribute');
      attributes.set(attribute, value);
    }
  }

  /** At `<!`: never accepted, but the reason says what it was. */
  private markup(): never {
    const rest = this.text.slice(this.pos, this.pos + 9);
    if (rest.startsWith('!DOCTYPE')) fail('DOCTYPE not allowed');
    if (rest.startsWith('!--')) fail('comment not allowed');
    if (rest.startsWith('![CDATA[')) fail('CDATA not allowed');
    if (rest.length < 9 && '!DOCTYPE'.startsWith(rest)) fail('unterminated');
    fail('markup not allowed');
  }

  /** At `</`: the end tag of `name`. */
  private endTag(name: string): void {
    this.pos += 2;
    const found = this.name();
    this.skipSpace();
    if (this.code() !== GT || found !== name) fail('mismatched end tag');
    this.pos += 1;
  }

  /**
   * Between the children of a container: whitespace only. Returns true at the container's
   * end tag, false at the next child's start tag.
   */
  private nextChild(container: string): boolean {
    this.skipSpace();
    if (this.code() !== LT) fail('unexpected text');
    if (this.text.charCodeAt(this.pos + 1) === SLASH) {
      this.endTag(container);
      return true;
    }
    return false;
  }

  /** The text of a leaf element up to its end tag; another element there is a fourth level. */
  private leafText(tag: StartTag, depth: number): string {
    if (tag.selfClosing) return '';
    let value = '';
    let runStart = this.pos;
    for (;;) {
      const c = this.code();
      if (c === LT) {
        value += this.text.slice(runStart, this.pos);
        if (this.text.charCodeAt(this.pos + 1) === SLASH) {
          this.endTag(tag.name);
          return value;
        }
        // A start tag (or `<!`, `<?`) inside a leaf: checked by the same rules as any other.
        this.startTag(depth + 1);
        fail('too deeply nested');
      }
      if (c === AMP) {
        value += this.text.slice(runStart, this.pos) + this.reference();
        runStart = this.pos;
      } else {
        this.pos += 1;
      }
    }
  }

  event(): SysmonXmlEvent {
    this.skipSpace();
    if (this.pos >= this.text.length || this.text.charCodeAt(this.pos) !== LT) {
      throw new XmlError('not a Sysmon event (no <Event> element)');
    }
    const root = this.startTag(1);
    if (root.name !== 'Event') throw new XmlError('not a Sysmon event (no <Event> element)');

    const event: SysmonXmlEvent = {
      eventId: -1,
      provider: undefined,
      channel: undefined,
      computer: undefined,
      systemTime: undefined,
      data: [],
    };
    let eventIdText: string | undefined;
    let system = false;
    let eventData = false;
    if (!root.selfClosing) {
      while (!this.nextChild('Event')) {
        const child = this.startTag(2);
        if (child.name === 'System' && !system) {
          system = true;
          eventIdText = this.system(child, event);
        } else if (child.name === 'EventData' && !eventData) {
          eventData = true;
          this.eventData(child, event);
        } else {
          fail('unexpected element');
        }
      }
    }
    this.skipSpace();
    if (this.pos < this.text.length) fail('content after the event');
    if (!system) fail('missing System');
    if (eventIdText === undefined) fail('missing EventID');
    if (!/^\d{1,5}$/.test(eventIdText.trim())) fail('invalid EventID');
    const eventId = Number(eventIdText.trim());
    if (eventId > 65_535) fail('invalid EventID');
    event.eventId = eventId;
    return event;
  }

  /** Reads `System` into `event`; returns the text of `EventID`. The first of a name wins. */
  private system(tag: StartTag, event: SysmonXmlEvent): string | undefined {
    let eventId: string | undefined;
    if (tag.selfClosing) return eventId;
    while (!this.nextChild('System')) {
      const child = this.startTag(3);
      const text = this.leafText(child, 3);
      switch (child.name) {
        case 'EventID':
          eventId ??= text;
          break;
        case 'Provider':
          event.provider ??= child.attributes.get('Name');
          break;
        case 'TimeCreated':
          event.systemTime ??= child.attributes.get('SystemTime');
          break;
        case 'Channel':
          event.channel ??= text;
          break;
        case 'Computer':
          event.computer ??= text;
          break;
        default:
          break;
      }
    }
    return eventId;
  }

  private eventData(tag: StartTag, event: SysmonXmlEvent): void {
    if (tag.selfClosing) return;
    while (!this.nextChild('EventData')) {
      const child = this.startTag(3);
      if (child.name !== 'Data') fail('unexpected element');
      const text = this.leafText(child, 3);
      const name = child.attributes.get('Name');
      if (name !== undefined) event.data.push([name, text]);
    }
  }
}

/** Read one Sysmon for Linux event. */
export function readSysmonXml(text: string): SysmonXmlResult {
  if (text.length > MAX_XML_LENGTH) return { ok: false, reason: 'Sysmon XML too long' };
  try {
    return { ok: true, event: new Reader(text).event() };
  } catch (error) {
    if (error instanceof XmlError) return { ok: false, reason: error.reason };
    throw error;
  }
}
