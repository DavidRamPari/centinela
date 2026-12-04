/**
 * The four JSON shapes a Windows event may take (ARCHITECTURE §4.4), validated with zod:
 *
 * - nested, as Windows event exports and SigmaHQ's regression samples write it:
 *   `{"Event": {"System": {"Provider": {"#attributes": {"Name": "..."}}, "EventID": 4625,
 *   "Channel": "Security", "Computer": "...", "TimeCreated": {"#attributes":
 *   {"SystemTime": "..."}}}, "EventData": {...}}}`, with `UserData` instead of
 *   `EventData` for some events;
 * - flat: `{"EventID": 1, "Computer": "...", "Channel": "...", "UtcTime": "...", ...}`;
 * - Winlogbeat's: `{"@timestamp": "...", "winlog": {"event_id": "4625", "channel":
 *   "Security", "provider_name": "...", "computer_name": "...", "event_data": {...}}}`;
 * - Fluent Bit's (its `winevtlog` input): flat like the second, with the event data in
 *   `EventData` (`event_data_as_map`) or, without names, in `StringInserts`:
 *   `{"ProviderName": "...", "ProviderGuid": "{...}", "EventID": 4625, "Keywords":
 *   "0x8010000000000000", "TimeCreated": "2026-10-21 09:03:12 -0500", "EventRecordID":
 *   1234, "Channel": "Security", "Computer": "...", "UserID": "...", "Message": "...",
 *   "EventData": {...}}`.
 *
 * Only the envelope is typed; event data stays a record of unknown values and is turned
 * into fields in `fields.ts`. zod's records drop `__proto__` keys, so attacker-chosen
 * keys cannot reach an object's prototype.
 */
import { z } from 'zod';

const MAX_EVENT_ID = 65_535;

/**
 * `1`, `"1"` or, in some XML-to-JSON converters, `{"#text": "1", "#attributes": {...}}`.
 */
const eventIdValueSchema = z.union([
  z.number().int().min(0).max(MAX_EVENT_ID),
  z
    .string()
    .regex(/^\d{1,5}$/)
    .transform(Number)
    .pipe(z.number().max(MAX_EVENT_ID)),
]);
export const eventIdSchema = z.union([
  eventIdValueSchema,
  z.object({ '#text': eventIdValueSchema }).transform((value) => value['#text']),
]);

export const dataSchema = z.record(z.string(), z.unknown());
export type EventDataRecord = z.infer<typeof dataSchema>;

const attributesOf = <T extends z.ZodType>(attributes: T) =>
  z.object({ '#attributes': attributes.optional() }).optional();

export const nestedEventSchema = z.object({
  Event: z.object({
    System: z.object({
      Provider: attributesOf(z.object({ Name: z.string().optional() })),
      EventID: eventIdSchema,
      Channel: z.string().optional(),
      Computer: z.string().optional(),
      /** A bit mask in hexadecimal: `0x8010000000000000` is an audit failure. */
      Keywords: z.string().optional(),
      TimeCreated: attributesOf(z.object({ SystemTime: z.string().optional() })),
    }),
    // Events without data carry `null` or an empty element in some exports.
    EventData: dataSchema.nullish(),
    UserData: dataSchema.nullish(),
  }),
});
export type NestedEvent = z.infer<typeof nestedEventSchema>;

/** The flat shape's envelope; every key of the object (these included) is event data. */
export const flatEnvelopeSchema = z.object({
  EventID: eventIdSchema,
  Computer: z.string().optional(),
  TimeCreated: z.string().optional(),
  ProviderName: z.string().optional(),
  Channel: z.string().optional(),
  Keywords: z.string().optional(),
});
export type FlatEnvelope = z.infer<typeof flatEnvelopeSchema>;

/**
 * Winlogbeat's event (`winlog.*`, ECS `@timestamp`). Winlogbeat 7 writes `event_id` as a
 * number, 8 as a string; `keywords` are names (`Audit Failure`), not the bit mask.
 */
export const winlogbeatEventSchema = z.object({
  '@timestamp': z.string().optional(),
  winlog: z.object({
    event_id: eventIdSchema,
    channel: z.string().optional(),
    provider_name: z.string().optional(),
    computer_name: z.string().optional(),
    keywords: z.array(z.string()).optional(),
    time_created: z.string().optional(),
    event_data: dataSchema.nullish(),
    user_data: dataSchema.nullish(),
  }),
});
export type WinlogbeatEvent = z.infer<typeof winlogbeatEventSchema>;

/**
 * Fluent Bit's record (`winevtlog`): the flat envelope plus `EventData`, a map of the
 * event's named data (`event_data_as_map`), or `StringInserts`, the same values without
 * their names. `TimeCreated` is local time with its offset, to the second.
 */
export const fluentBitEventSchema = flatEnvelopeSchema.extend({
  /** `0x` text, or the integer 0 that `pack.c` writes when the event has no keywords. */
  Keywords: z.union([z.string(), z.literal(0).transform(() => undefined)]).optional(),
  EventData: dataSchema.nullish(),
  StringInserts: z.array(z.unknown()).nullish(),
});
export type FluentBitEvent = z.infer<typeof fluentBitEventSchema>;

/**
 * Whether a flat record came from Fluent Bit: its envelope always carries `ProviderGuid`
 * and `EventRecordID`, and its data is nested under `EventData` or `StringInserts`
 * instead of beside the envelope.
 */
export function isFluentBitRecord(value: Readonly<Record<string, unknown>>): boolean {
  return (
    Object.hasOwn(value, 'EventData') ||
    Object.hasOwn(value, 'StringInserts') ||
    (Object.hasOwn(value, 'ProviderGuid') && Object.hasOwn(value, 'EventRecordID'))
  );
}
