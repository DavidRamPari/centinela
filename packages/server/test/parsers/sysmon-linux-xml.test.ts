/**
 * The XML reader for Sysmon for Linux events (ARCHITECTURE §4.7) against hostile input,
 * written before the reader (S15). It reads one schema, `Event` → `System` and `EventData`
 * → `Data`, as pugixml writes it: no DOCTYPE, no entities beyond the five predefined ones
 * and character references, at most three levels, a few attributes per element and a
 * bounded number of elements. Everything else is rejected with a fixed reason, never with
 * text from the input, and in time linear in the input, which is itself bounded.
 */
import { describe, expect, it } from 'vitest';
import {
  MAX_XML_ATTRIBUTE_LENGTH,
  MAX_XML_ATTRIBUTES,
  MAX_XML_ELEMENTS,
  MAX_XML_LENGTH,
  readSysmonXml,
  type SysmonXmlEvent,
} from '../../src/parsers/sysmon-linux/xml.js';

/** An event as Sysmon for Linux writes it (pugixml, `format_raw | format_no_declaration`). */
function sysmonXml(
  data: ReadonlyArray<readonly [string, string]>,
  options: { eventId?: string; computer?: string; systemTime?: string } = {},
): string {
  const items = data.map(([name, value]) => `<Data Name="${name}">${value}</Data>`).join('');
  return (
    '<Event><System><Provider Name="Linux-Sysmon" Guid="{ff032593-a8d3-4f13-b0d6-01fc615a0f97}"/>' +
    `<EventID>${options.eventId ?? '1'}</EventID><Version>5</Version><Level>4</Level><Task>1</Task>` +
    '<Opcode>0</Opcode><Keywords>0x8000000000000000</Keywords>' +
    `<TimeCreated SystemTime="${options.systemTime ?? '2026-10-21T19:03:12.130871000Z'}"/>` +
    '<EventRecordID>48211</EventRecordID><Correlation/><Execution ProcessID="812" ThreadID="812"/>' +
    `<Channel>Linux-Sysmon/Operational</Channel><Computer>${options.computer ?? 'host01'}</Computer>` +
    `<Security UserId="0"/></System><EventData>${items}</EventData></Event>`
  );
}

const PROCESS: ReadonlyArray<readonly [string, string]> = [
  ['RuleName', '-'],
  ['UtcTime', '2026-10-21 19:03:12.127'],
  ['ProcessGuid', '{5a2c9f10-e7a0-6718-c5a1-9b3e01560000}'],
  ['ProcessId', '23210'],
  ['Image', '/usr/bin/bash'],
  ['CommandLine', 'bash -c whoami'],
  ['CurrentDirectory', '/opt/app'],
  ['User', 'user01'],
  ['ParentImage', '/usr/lib/jvm/java-17-openjdk-amd64/bin/java'],
];

function read(text: string): SysmonXmlEvent {
  const result = readSysmonXml(text);
  if (!result.ok) throw new Error(`rejected: ${result.reason}`);
  return result.event;
}

function rejection(text: string): string {
  const result = readSysmonXml(text);
  if (result.ok) throw new Error('accepted');
  return result.reason;
}

/** The reason, and how long the reader took, in milliseconds. */
function timedRejection(text: string): { reason: string; ms: number } {
  const started = performance.now();
  const reason = rejection(text);
  return { reason, ms: performance.now() - started };
}

/**
 * Generous on purpose: these inputs are rejected in well under a millisecond on the
 * development machine (docs/decisions/S15.md, S15-04, has the measured numbers). The bound
 * only has to tell linear work from the exponential or quadratic kind, also when the
 * machine is busy with other test files.
 */
const BOUND_MS = 250;

describe('readSysmonXml: the schema it is written for', () => {
  it('reads the envelope and the data of a process creation event', () => {
    const event = read(sysmonXml(PROCESS));
    expect(event).toEqual({
      eventId: 1,
      provider: 'Linux-Sysmon',
      channel: 'Linux-Sysmon/Operational',
      computer: 'host01',
      systemTime: '2026-10-21T19:03:12.130871000Z',
      data: PROCESS.map(([name, value]) => [name, value]),
      cut: false,
    });
  });

  it('decodes the predefined entities and character references pugixml writes', () => {
    const event = read(
      sysmonXml([
        ['CommandLine', 'bash -c &quot;id &gt;&amp; /dev/null&quot; &lt;&apos;x&apos;'],
        ['CurrentDirectory', 'tab&#09;ctl&#01;&#x41;&#128512;'],
      ]),
    );
    expect(event.data).toEqual([
      ['CommandLine', 'bash -c "id >& /dev/null" <\'x\''],
      ['CurrentDirectory', 'tab\tctl\u0001A😀'],
    ]);
  });

  it('takes single-quoted attributes, spaces around them, empty elements in both forms and whitespace between elements', () => {
    const text =
      "<Event>\n  <System>\n    <Provider Name = 'Linux-Sysmon' />\n    <EventID>3</EventID>\n" +
      '    <Correlation></Correlation>\n    <Computer>host01</Computer>\r\n  </System>\n' +
      '  <EventData>\n    <Data Name="Initiated">true</Data>\n    <Data Name="Empty"/>\n' +
      '    <Data Name="AlsoEmpty"></Data>\n  </EventData>\n</Event>\n';
    expect(read(text)).toMatchObject({
      eventId: 3,
      provider: 'Linux-Sysmon',
      computer: 'host01',
      data: [
        ['Initiated', 'true'],
        ['Empty', ''],
        ['AlsoEmpty', ''],
      ],
    });
  });

  it('reads an event without EventData, and ignores System elements it does not use', () => {
    const text = '<Event><System><EventID>4</EventID><Unknown a="1">x</Unknown></System></Event>';
    expect(read(text)).toEqual({
      eventId: 4,
      provider: undefined,
      channel: undefined,
      computer: undefined,
      systemTime: undefined,
      data: [],
      cut: false,
    });
  });

  it('keeps Data elements in order, including names that are not field names', () => {
    const event = read(
      sysmonXml([
        ['__proto__', 'a'],
        ['constructor', 'b'],
        ['Image', '/usr/bin/id'],
        ['Image', '/second'],
      ]),
    );
    expect(event.data).toEqual([
      ['__proto__', 'a'],
      ['constructor', 'b'],
      ['Image', '/usr/bin/id'],
      ['Image', '/second'],
    ]);
  });

  it('skips Data elements without a Name', () => {
    expect(read(sysmonXml([])).data).toEqual([]);
    const text = sysmonXml([['Image', '/usr/bin/id']]).replace(
      '<EventData>',
      '<EventData><Data>unnamed</Data>',
    );
    expect(read(text).data).toEqual([['Image', '/usr/bin/id']]);
  });

  it.each([
    ['no EventID', '<Event><System><Computer>h</Computer></System></Event>', 'missing EventID'],
    ['a word for EventID', sysmonXml(PROCESS, { eventId: 'one' }), 'invalid EventID'],
    ['an EventID too large', sysmonXml(PROCESS, { eventId: '65536' }), 'invalid EventID'],
    ['no System', '<Event><EventData></EventData></Event>', 'missing System'],
    [
      'another root',
      '<Events><System><EventID>1</EventID></System></Events>',
      'not a Sysmon event',
    ],
  ])('rejects an event with %s', (_label, text, reason) => {
    expect(rejection(text)).toContain(reason);
  });
});

describe('readSysmonXml: hostile input', () => {
  const lol = (n: number) => `&lol${n};`.repeat(10);
  const billionLaughs =
    '<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol">' +
    Array.from({ length: 9 }, (_, i) => `<!ENTITY lol${i + 1} "${lol(i)}">`).join('') +
    ']><Event><System><EventID>1</EventID></System><EventData><Data Name="CommandLine">&lol9;</Data></EventData></Event>';

  it.each([
    ['a billion laughs behind an XML declaration', billionLaughs, 'processing instruction'],
    [
      'a billion laughs without the declaration',
      billionLaughs.replace('<?xml version="1.0"?>', ''),
      'DOCTYPE not allowed',
    ],
    [
      'an external entity (XXE)',
      '<!DOCTYPE e [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><Event><System><EventID>1</EventID></System><EventData><Data Name="CommandLine">&xxe;</Data></EventData></Event>',
      'DOCTYPE not allowed',
    ],
    [
      'a DOCTYPE after leading whitespace',
      '  \n<!DOCTYPE Event><Event><System><EventID>1</EventID></System></Event>',
      'DOCTYPE not allowed',
    ],
    [
      'a DOCTYPE inside the event',
      '<Event><!DOCTYPE x><System><EventID>1</EventID></System></Event>',
      'DOCTYPE not allowed',
    ],
    ['an undeclared entity', sysmonXml([['CommandLine', '&xxe;']]), 'entity not allowed'],
    [
      'an entity in an attribute',
      sysmonXml(PROCESS).replace('Name="Image"', 'Name="&xxe;"'),
      'entity not allowed',
    ],
    ['a long entity name', sysmonXml([['CommandLine', `&${'a'.repeat(5000)};`]]), 'reference'],
    ['a bare ampersand', sysmonXml([['CommandLine', 'a & b']]), 'reference'],
    ['a reference to NUL', sysmonXml([['CommandLine', '&#0;']]), 'character reference'],
    ['a reference to a surrogate', sysmonXml([['CommandLine', '&#xD800;']]), 'character reference'],
    ['a reference past Unicode', sysmonXml([['CommandLine', '&#x110000;']]), 'character reference'],
    ['a decimal reference too long', sysmonXml([['CommandLine', '&#99999999;']]), 'reference'],
    ['a CDATA section', sysmonXml([['CommandLine', '<![CDATA[<x>]]>']]), 'CDATA not allowed'],
    ['a comment', sysmonXml([['CommandLine', '<!-- x -->']]), 'comment not allowed'],
    [
      'a processing instruction',
      sysmonXml([['CommandLine', '<?php x ?>']]),
      'processing instruction',
    ],
  ])('rejects %s', (_label, text, reason) => {
    const { reason: got, ms } = timedRejection(text);
    expect(got).toContain(reason);
    expect(ms).toBeLessThan(BOUND_MS);
  });

  it('rejects deep nesting at the fourth level, whatever follows', () => {
    const deep = `<Event><System><EventID>1</EventID><Provider>${'<a>'.repeat(20_000)}`;
    const { reason, ms } = timedRejection(deep);
    expect(reason).toBe('invalid Sysmon XML: too deeply nested');
    expect(ms).toBeLessThan(BOUND_MS);
    expect(rejection(sysmonXml([['CommandLine', '<b>x</b>']]))).toBe(
      'invalid Sysmon XML: too deeply nested',
    );
    // Event inside Event inside Event: the second one is already not the schema.
    const nestedEvents = '<Event>'.repeat(9_000);
    expect(nestedEvents.length).toBeLessThan(MAX_XML_LENGTH);
    expect(rejection(nestedEvents)).toBe('invalid Sysmon XML: unexpected element');
  });

  it('rejects a megabyte of input before reading it, and long attributes or many of them within it', () => {
    const megabyteOfAttributes = `<Event ${'a="b" '.repeat(200_000)}>`;
    expect(megabyteOfAttributes.length).toBeGreaterThan(1_000_000);
    const tooLong = timedRejection(megabyteOfAttributes);
    expect(tooLong.reason).toBe('Sysmon XML too long');
    expect(tooLong.ms).toBeLessThan(BOUND_MS);

    // Within the length bound: the count and the length of attributes are bounded too.
    const many = `<Event ${Array.from({ length: 5_000 }, (_, i) => `a${i}="b"`).join(' ')}>`;
    expect(many.length).toBeLessThan(MAX_XML_LENGTH);
    const manyResult = timedRejection(many);
    expect(manyResult.reason).toBe('invalid Sysmon XML: too many attributes');
    expect(manyResult.ms).toBeLessThan(BOUND_MS);

    const long = `<Event a="${'x'.repeat(MAX_XML_LENGTH - 20)}">`;
    const longResult = timedRejection(long);
    expect(longResult.reason).toBe('invalid Sysmon XML: attribute too long');
    expect(longResult.ms).toBeLessThan(BOUND_MS);

    const fewEnough = `<Event ${Array.from({ length: MAX_XML_ATTRIBUTES }, (_, i) => `a${i}="${'x'.repeat(MAX_XML_ATTRIBUTE_LENGTH)}"`).join(' ')}><System><EventID>1</EventID></System></Event>`;
    expect(read(fewEnough).eventId).toBe(1);
    const duplicate = '<Event a="1" a="2"><System><EventID>1</EventID></System></Event>';
    expect(rejection(duplicate)).toBe('invalid Sysmon XML: duplicate attribute');
  });

  it('rejects more elements than any Sysmon event has', () => {
    const items = Array.from({ length: MAX_XML_ELEMENTS }, (_, i): [string, string] => [
      `F${i}`,
      'v',
    ]);
    const { reason, ms } = timedRejection(sysmonXml(items));
    expect(reason).toBe('invalid Sysmon XML: too many elements');
    expect(ms).toBeLessThan(BOUND_MS);
  });

  // Input that ends after System is read up to the cut since the review (S15-R01,
  // `sysmon-linux-cut.test.ts`); before that, the event cannot be told what it is.
  it.each([
    ['in an attribute value', '<Event><System><Provider Name="Linux-Sysm'],
    ['in an element name', '<Event><Sys'],
    ['in the text of System', sysmonXml(PROCESS).slice(0, 300)],
    ['at the start', '<'],
  ])('rejects input that ends before System does: %s', (_label, text) => {
    const { reason, ms } = timedRejection(text);
    expect(reason).toBe('invalid Sysmon XML: unterminated');
    expect(ms).toBeLessThan(BOUND_MS);
  });

  it.each([
    ['in a start tag', '<Event><System><EventID>1</EventID></System><EventData><Data Name="Image"'],
    ['in text, as rsyslog cuts a long line', sysmonXml(PROCESS).slice(0, 700)],
    ['after the last element', sysmonXml(PROCESS).slice(0, -'</Event>'.length)],
    ['in the last end tag', sysmonXml(PROCESS).slice(0, -1)],
    ['in a reference', `${sysmonXml([['CommandLine', 'a']]).split('>a<')[0] ?? ''}>&am`],
  ])('reads input that ends %s up to the cut, in bounded time', (_label, text) => {
    const started = performance.now();
    const event = read(text);
    expect(performance.now() - started).toBeLessThan(BOUND_MS);
    expect(event.cut).toBe(true);
    expect(event.eventId).toBe(1);
  });

  it.each([
    [
      'an end tag that does not match',
      '<Event><System><EventID>1</EventID></Event>',
      'mismatched end tag',
    ],
    [
      'text between elements',
      '<Event>text<System><EventID>1</EventID></System></Event>',
      'unexpected text',
    ],
    [
      'an element EventData does not have',
      sysmonXml([]).replace('<EventData>', '<EventData><Script/>'),
      'unexpected element',
    ],
    [
      'a second event after the first',
      `${sysmonXml(PROCESS)}${sysmonXml(PROCESS)}`,
      'content after the event',
    ],
    ['text after the event', `${sysmonXml(PROCESS)} trailing`, 'content after the event'],
    [
      'a less-than sign in an attribute',
      '<Event a="<x>"><System><EventID>1</EventID></System></Event>',
      'invalid attribute value',
    ],
    [
      'an unquoted attribute',
      '<Event a=b><System><EventID>1</EventID></System></Event>',
      'invalid attribute',
    ],
    ['an element name too long', `<Event><${'S'.repeat(65)}/></Event>`, 'invalid name'],
    [
      'a name with a NUL character',
      '<Event\u0000><System><EventID>1</EventID></System></Event>',
      'invalid',
    ],
    ['a name that starts with a digit', '<Event><1System/></Event>', 'invalid name'],
    ['no element at all', 'just text', 'not a Sysmon event'],
    ['an empty string', '', 'not a Sysmon event'],
  ])('rejects %s', (_label, text, reason) => {
    expect(rejection(text)).toContain(reason);
  });

  it('never puts text from the input in a reason', () => {
    const marker = 'ZZ-MARKER-ZZ';
    const inputs = [
      `<${marker}>`,
      `<Event><${marker}/></Event>`,
      `<Event><System><EventID>${marker}</EventID></System></Event>`,
      sysmonXml([['CommandLine', `&${marker};`]]),
      `<!DOCTYPE ${marker}>`,
      `<Event ${marker}=${marker}>`,
    ];
    for (const text of inputs) expect(rejection(text)).not.toContain(marker);
  });

  it('reads the longest event it accepts in linear time, entities included', () => {
    const value = '&amp;&lt;&#65;x'.repeat(4_000);
    const text = sysmonXml([['CommandLine', value]]);
    expect(text.length).toBeLessThanOrEqual(MAX_XML_LENGTH);
    const started = performance.now();
    const event = read(text);
    expect(performance.now() - started).toBeLessThan(BOUND_MS);
    expect(event.data[0]?.[1]).toBe('&<Ax'.repeat(4_000));
  });
});
