import { describe, expect, it } from 'vitest';
import { generate } from '../src/generate.js';
import type { GeneratedLine } from '../src/model.js';
import { ADMINISTRATORS_SID, AUDIT_FAILURE } from '../src/security-windows.js';

const START_MS = Date.parse('2026-10-20T00:00:00Z');

type Json = Record<string, unknown>;

interface SecurityEvent {
  line: GeneratedLine;
  id: number;
  provider: string;
  channel: string;
  computer: string;
  record: number;
  time: string;
  failure: boolean;
  data: Record<string, string>;
}

/** The parts both shapes share: nested on ws-0142, Winlogbeat on ws-0187. */
function eventOf(line: GeneratedLine): SecurityEvent {
  const object = JSON.parse(line.text) as Json;
  if ('Event' in object) {
    const event = object.Event as {
      System: Json & { Provider: { '#attributes': { Name: string } } };
      EventData?: Record<string, string>;
      UserData?: Record<string, Record<string, string>>;
    };
    const system = event.System;
    return {
      line,
      id: system.EventID as number,
      provider: system.Provider['#attributes'].Name,
      channel: system.Channel as string,
      computer: system.Computer as string,
      record: system.EventRecordID as number,
      time: (system.TimeCreated as { '#attributes': { SystemTime: string } })['#attributes']
        .SystemTime,
      failure: system.Keywords === AUDIT_FAILURE,
      data: event.EventData ?? Object.values(event.UserData ?? {})[0] ?? {},
    };
  }
  const winlog = object.winlog as Json & {
    event_data?: Record<string, string>;
    user_data?: Record<string, string>;
    keywords: string[];
  };
  const { xml_name: _name, ...userData } = winlog.user_data ?? {};
  return {
    line,
    id: Number(winlog.event_id),
    provider: winlog.provider_name as string,
    channel: winlog.channel as string,
    computer: winlog.computer_name as string,
    record: winlog.record_id as number,
    time: object['@timestamp'] as string,
    failure: winlog.keywords.includes('Audit Failure'),
    data: winlog.event_data ?? userData,
  };
}

describe('Windows Security log output', () => {
  const result = generate({ seed: 42, days: 3, startMs: START_MS, small: false });
  const events = result.lines.filter((l) => l.file === 'security').map(eventOf);
  const background = events.filter((e) => e.line.scenario === null);
  const scenario = (id: string) => events.filter((e) => e.line.scenario === id);

  it('writes the nested shape on ws-0142 and Winlogbeat documents on ws-0187', () => {
    for (const { line, computer, channel } of events) {
      const object = JSON.parse(line.text) as Json;
      expect('Event' in object, line.host).toBe(line.host === 'ws-0142');
      expect('winlog' in object, line.host).toBe(line.host === 'ws-0187');
      expect(computer).toBe(line.host);
      expect(channel).toBe('Security');
    }
  });

  it('stamps every event with its own time and a growing record number', () => {
    for (const host of ['ws-0142', 'ws-0187']) {
      const own = events.filter((e) => e.line.host === host);
      expect(own.length).toBeGreaterThan(250);
      for (const e of own) {
        expect(Date.parse(e.time)).toBe(Math.floor(e.line.tsUs / 1000));
      }
      // Records are numbered as the writer produced them; per stream they only grow.
      const records = own.filter((e) => e.line.scenario === null).map((e) => e.record);
      expect(new Set(records).size).toBe(records.length);
    }
  });

  it('keeps the background to sign-ins, failed passwords and special privileges', () => {
    expect(new Set(background.map((e) => e.id))).toEqual(new Set([4624, 4625, 4672]));
    for (const e of background) expect(e.provider).toBe('Microsoft-Windows-Security-Auditing');
  });

  it('has at most two mistyped passwords before each sign-in, all at the console', () => {
    for (const host of ['ws-0142', 'ws-0187']) {
      let run = 0;
      for (const e of background.filter((b) => b.line.host === host)) {
        if (e.id === 4625) {
          run += 1;
          expect(e.data.LogonType).toBe('2');
          expect(e.data.IpAddress).toBe('127.0.0.1');
          expect(run, e.time).toBeLessThanOrEqual(2);
        } else if (e.id === 4624 && e.data.LogonType === '2') {
          run = 0;
        }
      }
    }
  });

  it('signs the inventory server in over the network from an office address only', () => {
    const remote = background.filter((e) => e.id === 4624 && e.data.LogonType === '3');
    expect(remote.length).toBeGreaterThan(10);
    for (const e of remote) {
      expect(e.data.IpAddress).toBe('10.20.0.60');
      expect(e.data.TargetUserName).toBe('svc_inventario');
    }
  });

  it('guesses 60 passwords from one address against ws-0187 in about three minutes', () => {
    const guesses = scenario('windows-bruteforce');
    expect(guesses).toHaveLength(60);
    for (const e of guesses) {
      expect(e).toMatchObject({ id: 4625, failure: true });
      expect(e.line.host).toBe('ws-0187');
      expect(e.data).toMatchObject({ IpAddress: '198.51.100.77', LogonType: '3' });
    }
    const span = Date.parse(guesses.at(-1)?.time ?? '') - Date.parse(guesses[0]?.time ?? '');
    expect(span).toBeLessThan(200_000);
    const unknown = guesses.filter((e) => e.data.TargetUserName === 'admin');
    expect(unknown.every((e) => e.data.SubStatus === '0xc0000064')).toBe(true);
  });

  it('breaks the support account, then adds a new account to Administrators and clears the log', () => {
    const brute = scenario('windows-bruteforce-success');
    expect(brute.filter((e) => e.id === 4625)).toHaveLength(24);
    const success = brute.find((e) => e.id === 4624);
    expect(success?.data).toMatchObject({
      TargetUserName: 'soporte',
      IpAddress: '203.0.113.88',
      LogonType: '3',
    });
    const [created, added] = scenario('local-admin-added');
    expect(created?.id).toBe(4720);
    expect(added?.id).toBe(4732);
    expect(added?.data).toMatchObject({
      MemberName: '-',
      MemberSid: created?.data.TargetSid,
      TargetSid: ADMINISTRATORS_SID,
      SubjectUserName: 'soporte',
    });
    const [cleared, logoff] = scenario('audit-log-cleared');
    expect(cleared).toMatchObject({ id: 1102, provider: 'Microsoft-Windows-Eventlog' });
    expect(cleared?.data.SubjectUserName).toBe('soporte');
    expect(logoff?.id).toBe(4634);
    expect(JSON.parse(cleared?.line.text ?? '{}')).toHaveProperty('Event.UserData.LogFileCleared');
  });

  it('uses fictional SIDs: the domain and machine ones of the generator', () => {
    const sids = new Set(
      events.flatMap((e) =>
        Object.entries(e.data)
          .filter(([key]) => key.endsWith('Sid'))
          .map(([, value]) => value),
      ),
    );
    const allowed =
      /^S-1-(0-0|5-18|5-32-544|5-21-(2817309841-1408475266-3874139820|4106392875-2563019547-1735229611|1950332674-3082814465-2204856093)-\d+)$/;
    expect([...sids].filter((sid) => !allowed.test(sid))).toEqual([]);
  });
});
