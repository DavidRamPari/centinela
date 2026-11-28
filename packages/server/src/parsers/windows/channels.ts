/**
 * Windows event log channels and the Sigma `service` of each (ARCHITECTURE §4.4), from
 * the taxonomy appendix of the Sigma specification (`sigma-appendix-taxonomy.md`, Windows
 * folder, Service table). Differences with pySigma and with SigmaHQ's own test
 * configuration are recorded in `docs/decisions/S13.md` (S13-04):
 *
 * - `PowerShellCore/Operational` is also `powershell`, as pySigma and SigmaHQ's tests
 *   have it (the taxonomy lists it for `ps_script` and `ps_module`, not in this table);
 * - the ServiceBus channels also give `microsoft-servicebus-client`, the older name that
 *   one SigmaHQ rule still uses (pySigma keeps both);
 * - `smbserver-connectivity` is not in the taxonomy; SigmaHQ's test configuration
 *   (`tests/thor.yml`) maps it and one rule uses it.
 *
 * Channel names are matched without regard to ASCII case, as Sigma compares values.
 */

const SERVICES: ReadonlyArray<readonly [service: string, channels: readonly string[]]> = [
  ['application', ['Application']],
  [
    'application-experience',
    [
      'Microsoft-Windows-Application-Experience/Program-Telemetry',
      'Microsoft-Windows-Application-Experience/Program-Compatibility-Assistant',
    ],
  ],
  [
    'applocker',
    [
      'Microsoft-Windows-AppLocker/MSI and Script',
      'Microsoft-Windows-AppLocker/EXE and DLL',
      'Microsoft-Windows-AppLocker/Packaged app-Deployment',
      'Microsoft-Windows-AppLocker/Packaged app-Execution',
    ],
  ],
  ['appmodel-runtime', ['Microsoft-Windows-AppModel-Runtime/Admin']],
  ['appxdeployment-server', ['Microsoft-Windows-AppXDeploymentServer/Operational']],
  ['appxpackaging-om', ['Microsoft-Windows-AppxPackaging/Operational']],
  ['bitlocker', ['Microsoft-Windows-BitLocker/BitLocker Management']],
  ['bits-client', ['Microsoft-Windows-Bits-Client/Operational']],
  ['capi2', ['Microsoft-Windows-CAPI2/Operational']],
  [
    'certificateservicesclient-lifecycle-system',
    ['Microsoft-Windows-CertificateServicesClient-Lifecycle-System/Operational'],
  ],
  ['codeintegrity-operational', ['Microsoft-Windows-CodeIntegrity/Operational']],
  ['dhcp', ['Microsoft-Windows-DHCP-Server/Operational']],
  ['diagnosis-scripted', ['Microsoft-Windows-Diagnosis-Scripted/Operational']],
  ['dns-client', ['Microsoft-Windows-DNS Client Events/Operational']],
  ['dns-server', ['DNS Server']],
  ['dns-server-analytic', ['Microsoft-Windows-DNS-Server/Analytical']],
  ['dns-server-audit', ['Microsoft-Windows-DNS-Server/Audit']],
  ['driver-framework', ['Microsoft-Windows-DriverFrameworks-UserMode/Operational']],
  ['firewall-as', ['Microsoft-Windows-Windows Firewall With Advanced Security/Firewall']],
  ['hyper-v-worker', ['Microsoft-Windows-Hyper-V-Worker']],
  ['iis-configuration', ['Microsoft-IIS-Configuration/Operational']],
  ['kernel-event-tracing', ['Microsoft-Windows-Kernel-EventTracing']],
  [
    'kernel-shimengine',
    [
      'Microsoft-Windows-Kernel-ShimEngine/Operational',
      'Microsoft-Windows-Kernel-ShimEngine/Diagnostic',
    ],
  ],
  ['ldap', ['Microsoft-Windows-LDAP-Client/Debug']],
  ['lsa-server', ['Microsoft-Windows-LSA/Operational']],
  ['msexchange-management', ['MSExchange Management']],
  ['ntfs', ['Microsoft-Windows-Ntfs/Operational']],
  ['ntlm', ['Microsoft-Windows-NTLM/Operational']],
  ['openssh', ['OpenSSH/Operational']],
  ['powershell', ['Microsoft-Windows-PowerShell/Operational', 'PowerShellCore/Operational']],
  ['powershell-classic', ['Windows PowerShell']],
  ['printservice-admin', ['Microsoft-Windows-PrintService/Admin']],
  ['printservice-operational', ['Microsoft-Windows-PrintService/Operational']],
  ['security', ['Security']],
  [
    'security-mitigations',
    [
      'Microsoft-Windows-Security-Mitigations/Kernel Mode',
      'Microsoft-Windows-Security-Mitigations/User Mode',
    ],
  ],
  ['sense', ['Microsoft-Windows-SENSE/Operational']],
  [
    'servicebus-client',
    ['Microsoft-ServiceBus-Client/Operational', 'Microsoft-ServiceBus-Client/Admin'],
  ],
  [
    'microsoft-servicebus-client',
    ['Microsoft-ServiceBus-Client/Operational', 'Microsoft-ServiceBus-Client/Admin'],
  ],
  ['shell-core', ['Microsoft-Windows-Shell-Core/Operational']],
  ['smbclient-security', ['Microsoft-Windows-SmbClient/Security']],
  ['smbserver-connectivity', ['Microsoft-Windows-SMBServer/Connectivity']],
  ['sysmon', ['Microsoft-Windows-Sysmon/Operational']],
  ['system', ['System']],
  ['taskscheduler', ['Microsoft-Windows-TaskScheduler/Operational']],
  [
    'terminalservices-localsessionmanager',
    ['Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'],
  ],
  ['vhdmp', ['Microsoft-Windows-VHDMP/Operational']],
  ['windefend', ['Microsoft-Windows-Windows Defender/Operational']],
  ['wmi', ['Microsoft-Windows-WMI-Activity/Operational']],
];

/** `text` with A to Z lower-cased and every other character kept (S11-05). */
export function asciiLower(text: string): string {
  return text.replace(/[A-Z]+/g, (run) => run.toLowerCase());
}

/** Lower-cased channel → its Sigma services, in table order. */
const BY_CHANNEL: ReadonlyMap<string, readonly string[]> = (() => {
  const map = new Map<string, string[]>();
  for (const [service, channels] of SERVICES) {
    for (const channel of channels) {
      const key = asciiLower(channel);
      map.set(key, [...(map.get(key) ?? []), service]);
    }
  }
  return map;
})();

export const SYSMON_CHANNEL = 'Microsoft-Windows-Sysmon/Operational';
export const SECURITY_CHANNEL = 'Security';
export const SYSMON_PROVIDER = 'Microsoft-Windows-Sysmon';
export const SECURITY_PROVIDER = 'Microsoft-Windows-Security-Auditing';
export const EVENTLOG_PROVIDER = 'Microsoft-Windows-Eventlog';
export const POWERSHELL_PROVIDERS: readonly string[] = [
  'Microsoft-Windows-PowerShell',
  'PowerShellCore',
];

/** The Sigma services of a channel; empty when the taxonomy does not name it. */
export function servicesOf(channel: string): readonly string[] {
  return BY_CHANNEL.get(asciiLower(channel)) ?? [];
}

/** Every service a channel can give (for tests and the report). */
export function knownServices(): string[] {
  return SERVICES.map(([service]) => service);
}
