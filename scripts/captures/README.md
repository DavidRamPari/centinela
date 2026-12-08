# Captures

A capture is what a shipper really sent, kept as a test sample, so the parsers are checked against reality and not only against documentation. This repository is public: **never commit a raw capture.** Every capture goes through `npm run captures:sanitize` first, and you read the result before committing it.

| Path | Content |
| --- | --- |
| `captures.json` | One entry per capture: its file, the system and source it comes from, the placeholder name of its host, and what it must give (lines accepted and rejected, the titles of the alerts it raises) |
| `fluent-bit/*.ndjson` | Fluent Bit records, one JSON object per line, exactly as its `http` output sends them |

`packages/server/test/captures/captures.test.ts` adds each capture's host through `POST /api/hosts`, sends the capture the way the host's generated configuration says (the same URI and header, gzip NDJSON, `ack=stored`) and checks the expectations in `captures.json`. It also fails if a capture holds an address, a SID, an e-mail address, an SSH key fingerprint or a journal machine or boot identifier that is not a placeholder.

The three captures here now are built from Fluent Bit's documentation and source (`"recorded": false`): its `tail` record with the line under `message`, the record its `winevtlog` input writes (`plugins/in_winevtlog/pack.c`), and its `systemd` record of a journal entry, with the fields journald documents and the entry's time under `date`, where the http output of a host's configuration writes it. Replace them with recorded ones.

## Record a capture with Fluent Bit

Use a test machine, never one with real users' data.

1. Install Fluent Bit from its official page, <https://docs.fluentbit.io/manual/installation/getting-started-with-fluent-bit>, and verify the download as that page says: on Linux use its package repository and compare the signing key's fingerprint with the one on the page; on Windows compare `Get-FileHash` of the installer with the SHA256 the page lists.
2. In Centinela, open **Hosts → Add a host**, choose the system and the sources, and save the configuration it gives you as `capture.yaml`.
3. In `capture.yaml`, keep `service`, `inputs` and, where the journal is read, `filters`, and replace the whole `outputs` section with a file output, so nothing is sent anywhere:

   ```yaml
     outputs:
       - name: file
         match: "centinela.*"
         path: /tmp/centinela-capture      # on Windows: C:\centinela-capture
         format: plain
         mkdir: on
   ```

   `format: plain` writes each record as one JSON object per line, the same record the `http` output sends, in a file named after its tag (`centinela.linux_auth`, `centinela.windows_event`). The journal is the exception: a journal entry's time is not one of its fields but the record's, which the `http` output of a host's configuration adds under `date` and `plain` leaves out. For `centinela.journald` use `format: out_file`, which writes `tag: [time, {record}]`, and put the time back into each record afterwards (the parser reads `date` as seconds too):

   ```bash
   sed 's/^[^:]*: //' centinela.journald | jq -c '.[1] + {date: .[0]}' > journald.ndjson
   ```

    The token in the file is not used: revoke it in **Security** when you are done.
4. Create the folder where it keeps its place, as the add-host screen says (`sudo mkdir -p /var/lib/fluent-bit/centinela`; on Windows `New-Item -ItemType Directory -Force "C:\ProgramData\fluent-bit\centinela"`), and start Fluent Bit, which its packages do not put on the `PATH`: `sudo /opt/fluent-bit/bin/fluent-bit -c capture.yaml` on Linux, `& "C:\Program Files\fluent-bit\bin\fluent-bit.exe" -c capture.yaml` in PowerShell as an administrator on Windows. Then make the events you want to capture happen, for example:
   - Linux: a few failed SSH logins (`ssh nobody@localhost`), a successful one, `sudo -l` as a user without sudo;
   - Windows: a failed sign-in (`runas /user:nobody cmd`), a test account added to the local Administrators group, `whoami /priv` with Sysmon installed.
5. Stop Fluent Bit and copy the files from the capture folder.

## Sanitize it

Run the sanitizer once for all the files of one capture, so a user or a host keeps the same placeholder in all of them:

```bash
npm run captures:sanitize -- --out-dir scripts/captures/fluent-bit \
  --extra "Your Company" --extra "Your Full Name" \
  /path/to/centinela.linux_auth /path/to/centinela.windows_event
```

It replaces user names, host names, domains, SIDs, IP and MAC addresses, e-mail addresses, SSH key fingerprints (`SHA256:…` and the older sixteen pairs of hex digits), the key ID of an SSH certificate, the journal's identifiers of the machine, the boot, the journal file and a unit's run (`_MACHINE_ID`, `_BOOT_ID` and the like, also inside `__CURSOR`) and the names in profile paths (`C:\Users\<name>`, `/home/<name>`) with placeholders (`user01`, `host01`, `DOMAIN01`, `203.0.113.1`, `SHA256:fingerprint0…01`, ...), keeping names that identify nobody and that rules match (`root`, `SYSTEM`, `Administrators`, well-known SIDs, loopback addresses). It prints how many values of each kind it replaced, never the values.

Names in free text cannot be found by their shape: pass every word that could identify you, your company or your network with `--extra`. Then rename the files (`linux-auth-ubuntu-24.04.ndjson`) and **read every line**, searching for your name, your company, your domain and your network's addresses:

```bash
grep -i -E 'yourname|yourcompany|yourdomain' scripts/captures/fluent-bit/*.ndjson
```

## Add it

Add an entry to `captures.json` with `"recorded": true`, the `system` and `source`, the `host` exactly as the sanitized records name the machine (`host01`, or `host01.corp01.example` for a Windows computer in a domain, whose events carry its full name), and the expectations. The test adds the host under that name, and a host's token sends for that exact name only, so records that name the machine differently are counted as rejected. Run the test once to see what the capture raises, check that each alert makes sense, write the titles in `expect.alerts`, and run it again:

```bash
npx vitest run packages/server/test/captures
```

## Captures still to record

From S13 and S14:

- Fluent Bit on Linux: `/var/log/auth.log` on Ubuntu 24.04 (which `rsyslog` timestamp format it writes), `/var/log/secure` on a Red Hat family system, an nginx and an Apache access log.
- Fluent Bit on Windows, with `event_data_as_map` on: Security events 4624, 4625, 4688 (with command line auditing on), 4720, 4732 and 1102; Sysmon events 1, 3, 11, 12 and 22. Event 1102 matters most: its data is in `UserData`, and how Fluent Bit names it is not documented. One capture with `event_data_as_map` off as well, to see the `StringInserts` fallback.
- Winlogbeat 8 for a failed and a successful sign-in, a 4688, a 1102 and Sysmon 1, 3, 12 and 22, and the same events from Windows Event Forwarding or an `evtx` export converted to JSON (S13-07).

From S15 (`docs/decisions/S15.md`, S15-12), on a test machine with Ubuntu 24.04 and Sysmon for Linux from Microsoft's package repository, configured to log process creation, network connections and file creation:

- Sysmon's lines in `/var/log/syslog` (`grep ' sysmon: ' /var/log/syslog`) for a shell command, `curl` to a local address, a file created in `/tmp`, a command started from a worker thread (the Python reproduction in microsoft/SysmonForLinux#253) and one started from Java (`jshell`, then `Runtime.getRuntime().exec(new String[] {"sh", "-c", "id"})`), and a command line of about 9,000 characters, to see where rsyslog cuts it.
- The same events from the journal, with the sshd and sudo entries of a failed and a successful SSH login and a sudo command: `journalctl -o json --all -t sysmon -t sshd -t sudo --since "15 minutes ago"`.
- The same through Fluent Bit's `systemd` input, written to a file as above.

Sanitize the three together. They replace the samples built in `packages/server/test/parsers/sysmon-linux-samples.ts`, and the third replaces `fluent-bit/journald.ndjson`: **Hosts → Add a host** offers the journal now, so `captures.json` lists it. What to look at in the recorded one: which fields Fluent Bit sends for an entry, and whether any entry comes without `_SOURCE_REALTIME_TIMESTAMP`, so that its time is the record's.
