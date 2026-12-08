/**
 * Hosts (S14, ARCHITECTURE §8.3 and §9): what Centinela observes about each machine that
 * sends events, what an analyst states about it, and the request that adds a machine with
 * its token and its Fluent Bit configuration.
 */
import { z } from 'zod';
import { ingestTokenSchema } from './auth.js';
import { sourceTypeSchema, utcTimestampSchema, type SourceType } from './events.js';

/** The ingest endpoint's rule for `host` (`ingestQuerySchema`). */
export const hostNameSchema = z
  .string()
  .trim()
  .min(1)
  .max(255)
  .regex(/^[A-Za-z0-9._-]+$/, 'host may contain letters, digits, ".", "_" and "-"');

/**
 * `ok`: a signal within `silentAfterSeconds`; `silent`: none for longer; `waiting`: added
 * but nothing received yet. A host without a limit is never silent.
 */
export const HOST_STATUSES = ['ok', 'silent', 'waiting'] as const;
export const hostStatusSchema = z.enum(HOST_STATUSES);
export type HostStatus = z.infer<typeof hostStatusSchema>;

/** A host without a stated limit is silent after a day without a signal. */
export const DEFAULT_SILENT_AFTER_SECONDS = 24 * 60 * 60;
export const MIN_SILENT_AFTER_SECONDS = 60;
export const MAX_SILENT_AFTER_SECONDS = 365 * 24 * 60 * 60;
export const MAX_HOST_NOTE_LENGTH = 1000;

export const hostSummarySchema = z.object({
  name: z.string().min(1),
  /** Source types it sends, from its delivery streams. */
  sources: z.array(sourceTypeSchema),
  firstSeenAt: utcTimestampSchema.nullable(),
  /** When Centinela last received something from it. */
  lastSeenAt: utcTimestampSchema.nullable(),
  /** The newest event time it sent. */
  lastEventAt: utcTimestampSchema.nullable(),
  /** `lastSeenAt − lastEventAt`, in seconds: how far behind its events arrive. */
  lagSeconds: z.number().nullable(),
  eventsLast24h: z.number().int().nonnegative(),
  /**
   * Lines refused since it was first seen: lines Centinela could not read, or for another
   * host than the token allows (the name typed when it was added differs from the one in
   * its logs).
   */
  linesRejected: z.number().int().nonnegative(),
  /** Null: never silent. */
  silentAfterSeconds: z.number().int().nullable(),
  note: z.string().nullable(),
  /** Whether an analyst added it or stated something about it. */
  declared: z.boolean(),
  status: hostStatusSchema,
});
export type HostSummary = z.infer<typeof hostSummarySchema>;

export const hostListSchema = z.object({ items: z.array(hostSummarySchema) });
export type HostList = z.infer<typeof hostListSchema>;

export const hostNameParamsSchema = z.object({ name: hostNameSchema });

export const hostPatchBodySchema = z
  .object({
    silentAfterSeconds: z
      .number()
      .int()
      .min(MIN_SILENT_AFTER_SECONDS)
      .max(MAX_SILENT_AFTER_SECONDS)
      .nullable()
      .optional(),
    note: z.string().max(MAX_HOST_NOTE_LENGTH).nullable().optional(),
  })
  .strict()
  .refine((body) => body.silentAfterSeconds !== undefined || body.note !== undefined, {
    message: 'send silentAfterSeconds, note or both',
  });
export type HostPatchBody = z.infer<typeof hostPatchBodySchema>;

export const SHIPPER_SYSTEMS = ['linux', 'windows'] as const;
export const shipperSystemSchema = z.enum(SHIPPER_SYSTEMS);
export type ShipperSystem = z.infer<typeof shipperSystemSchema>;

/** What Fluent Bit reads on each system (ARCHITECTURE §2.5). */
export const SHIPPER_SOURCES: Readonly<Record<ShipperSystem, readonly SourceType[]>> = {
  linux: ['linux_auth', 'journald', 'nginx_access', 'apache_access'],
  windows: ['windows_event'],
};

/**
 * Sources of one host that carry the same events. The systemd journal holds what
 * `/var/log/auth.log` holds (sshd, sudo and the rest log to both where both exist), so a
 * host that sent the two would have every sign-in stored twice, and a rule that counts
 * failures would reach its threshold with half of them. A host reads one of the pair.
 */
export const SAME_EVENTS_SOURCES: ReadonlyArray<readonly [SourceType, SourceType]> = [
  ['linux_auth', 'journald'],
];

/** The first pair of `sources` that carry the same events, if any. */
export function sourcesWithSameEvents(
  sources: readonly SourceType[],
): readonly [SourceType, SourceType] | undefined {
  return SAME_EVENTS_SOURCES.find(([a, b]) => sources.includes(a) && sources.includes(b));
}

/** Why a host cannot read both sources of such a pair, in the API's words. */
export function sameEventsMessage(pair: readonly [SourceType, SourceType]): string {
  return `${pair[0]} and ${pair[1]} carry the same events: choose one`;
}

/** Windows channels Fluent Bit reads into `windows_event`. */
export const WINDOWS_CHANNELS = ['security', 'sysmon'] as const;
export const windowsChannelSchema = z.enum(WINDOWS_CHANNELS);
export type WindowsChannel = z.infer<typeof windowsChannelSchema>;

export const hostCreateBodySchema = z
  .object({
    name: hostNameSchema,
    system: shipperSystemSchema,
    sources: z.array(sourceTypeSchema).min(1).max(SHIPPER_SOURCES.linux.length),
    /** For Windows: the channels to read. */
    channels: z.array(windowsChannelSchema).max(2).optional(),
    /** Where Fluent Bit sends: Centinela's address as the host reaches it. */
    serverUrl: z.string().min(1).max(2048),
  })
  .strict()
  .superRefine((body, ctx) => {
    const allowed = SHIPPER_SOURCES[body.system];
    for (const source of body.sources) {
      if (!allowed.includes(source)) {
        ctx.addIssue({
          code: 'custom',
          path: ['sources'],
          message: `${source} is not read on ${body.system}`,
        });
      }
    }
    if (new Set(body.sources).size !== body.sources.length) {
      ctx.addIssue({ code: 'custom', path: ['sources'], message: 'a source is listed twice' });
    }
    const same = sourcesWithSameEvents(body.sources);
    if (same !== undefined) {
      ctx.addIssue({ code: 'custom', path: ['sources'], message: sameEventsMessage(same) });
    }
    if (body.system === 'windows' && (body.channels === undefined || body.channels.length === 0)) {
      ctx.addIssue({ code: 'custom', path: ['channels'], message: 'choose at least one channel' });
    }
    if (body.system === 'linux' && body.channels !== undefined) {
      ctx.addIssue({ code: 'custom', path: ['channels'], message: 'channels are for Windows' });
    }
  });
export type HostCreateBody = z.infer<typeof hostCreateBodySchema>;

/** Fluent Bit's official installation page, which says how to verify each download. */
export const FLUENT_BIT_INSTALL_URL =
  'https://docs.fluentbit.io/manual/installation/getting-started-with-fluent-bit';

/** Where Fluent Bit keeps its place in each log and its buffer, per system. */
export const FLUENT_BIT_STATE_DIR: Readonly<Record<ShipperSystem, string>> = {
  linux: '/var/lib/fluent-bit/centinela',
  windows: 'C:\\ProgramData\\fluent-bit\\centinela',
};

/**
 * Where the official Linux packages install Fluent Bit. A host that reads its journal
 * leaves out the entries this program wrote, its own messages (S14b-R01).
 */
export const FLUENT_BIT_LINUX_PROGRAM = '/opt/fluent-bit/bin/fluent-bit';

/** Where the official packages install Fluent Bit (it is not on the PATH). */
const FLUENT_BIT_BINARY: Readonly<Record<ShipperSystem, string>> = {
  linux: FLUENT_BIT_LINUX_PROGRAM,
  windows: '& "C:\\Program Files\\fluent-bit\\bin\\fluent-bit.exe"',
};

/**
 * The commands that set a configuration up on a host, shown in the file's own comments
 * and on the add-host screen, so both say the same thing. Windows commands are for
 * PowerShell run as an administrator.
 */
export function fluentBitCommands(system: ShipperSystem): {
  folder: string;
  protect: string;
  check: string;
  run: string;
} {
  const dir = FLUENT_BIT_STATE_DIR[system];
  const binary = FLUENT_BIT_BINARY[system];
  return system === 'windows'
    ? {
        folder: `New-Item -ItemType Directory -Force "${dir}"`,
        // Well-known SIDs (Administrators, SYSTEM): group names change with the language.
        protect: 'icacls fluent-bit.yaml /inheritance:r /grant:r *S-1-5-32-544:F *S-1-5-18:F',
        check: `${binary} --dry-run -c fluent-bit.yaml`,
        run: `${binary} -c fluent-bit.yaml`,
      }
    : {
        folder: `sudo mkdir -p ${dir}`,
        protect: 'sudo chown root:root fluent-bit.yaml && sudo chmod 600 fluent-bit.yaml',
        check: `sudo ${binary} --dry-run -c fluent-bit.yaml`,
        run: `sudo ${binary} -c fluent-bit.yaml`,
      };
}

export const shipperConfigSchema = z.object({
  filename: z.string().min(1),
  text: z.string().min(1),
});
export type ShipperConfig = z.infer<typeof shipperConfigSchema>;

export const hostCreatedSchema = z.object({
  host: hostSummarySchema,
  token: ingestTokenSchema,
  /** Shown once, inside `config` too. */
  secret: z.string(),
  config: shipperConfigSchema,
});
export type HostCreated = z.infer<typeof hostCreatedSchema>;
