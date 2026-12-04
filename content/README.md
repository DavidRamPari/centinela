# Content pack

`content/sigma/<rule-id>.json` holds, for each vendored SigmaHQ rule, an AI-generated bilingual investigation playbook and test fixtures, produced by `tools/content-pack` (see its README). The server loads the playbooks at start-up and serves them at `GET /api/rules/:id/playbook`; the dashboard shows them on alert and rule pages.

`content/centinela/<rule-id>.json` holds the same for Centinela's own rules (`rules/centinela/**`, `rules/correlation/**`, MIT), generated with `tools/content-pack/content_pack.py --origin centinela`. Correlation rules have a playbook and no fixtures: a correlation cannot be tested with single events. The server reads both folders.

## Fixture validation

`npm run content:validate` evaluates every fixture against its rule with Centinela's engine (positives must match, negatives must not) and writes:

- `docs/content-pack-report.md`: pass rates by rule folder, every failing fixture with the engine's reason, unsupported rules and rules without content;
- `content/sigma-failures.json`: each failing fixture (rule id, kind, index, event, reason). `tools/content-pack/content_pack.py repair` sends these back for correction, and the regression suite in `npm test` skips exactly these fixtures and requires every other one to pass. Re-run the command and commit both files whenever the content changes.

For Centinela's own content, run `npm run content:validate -- --content content/centinela`: it loads the full `rules/` folder with the engine's loader, evaluates the detection rules' fixtures, lists the correlation playbooks without evaluating them, and writes `content/centinela-report.md` and `content/centinela-failures.json`. Once `content/centinela` exists, the regression suite checks it too, so commit those files with it.

`--prune` moves failing fixtures to `content/sigma-rejected/` with their reason. It has not been run yet: the failing fixtures are kept for `repair` first.

Each file keeps the rule's author, link and license (Detection Rule License 1.1). The content is marked `"review": "unreviewed"` until a person checks it.

## First generation run (2026-10-25)

- Generator: `tools/content-pack` (`content-pack/1`), model `claude-opus-5-5` with effort `high`, through the Message Batches API.
- Input: the 1,231 vendored SigmaHQ rules in `rules/sigma/` (SigmaHQ commit `05d1031f`).
- Output: 1,221 files in `content/sigma/`. Each rule had up to two attempts. Cost: about $53.
- 10 rules had no file: Anthropic's safety filter stopped the answer in both attempts (`stop_reason: refusal`). Those rules detect offensive techniques, so their test events would have to contain attack command lines; they were left out instead of working around the filter. The second run covered them.
- Fixture validation (session S7, 2026-10-26): 4,843 of 4,851 fixtures pass (99.8%); see `docs/content-pack-report.md`.
- Fixture repair (2026-10-30): the failing fixtures were rewritten with `tools/content-pack` (`repair`), which sends each rule, its failing fixtures and the engine's error back to the model; 4,850 of 4,851 fixtures now pass (99.9%); the one that still fails belongs to a vendored rule that no event can match as written (see `docs/DETECTION.md`); see `docs/content-pack-report.md`.

## Second generation run (2026-12-02)

- Same generator and model, through the Message Batches API.
- Input: the 1,188 vendored SigmaHQ rules without a file, which are the 1,178 Windows rules vendored in S13 and the 10 that the safety filter stopped in the first run; and, with `--origin centinela`, the 6 Centinela rules added in S13 (4 detection rules and 2 correlations).
- Output: 1,188 files in `content/sigma/` and 6 in `content/centinela/`. Three rules came back with incomplete fixtures and were sent again (`retry`). Cost: about $47, including a sample of 5 rules run first.
- The safety filter stopped no answer, the ten of the first run included. They were sent with the same instructions as in October and nothing added for them. Their test events were read one by one: log records that hold the fragments their rules look for, with addresses from documentation ranges and no working tool or payload (the reverse shell events, for example, open a connection and write a few bytes).
- Fixture validation: 9,402 of 9,408 fixtures passed at first; `repair` rewrote the five new failures, and 9,407 of 9,408 pass now (99.9%). The one that fails is the October one. Centinela's content: 52 of 52 fixtures pass for 13 detection rules; the 7 correlations have a playbook only.

### Rules without content

Since the second run, every SigmaHQ rule vendored up to S13 and every Centinela rule has a file. The seven FortiGate rules vendored in S16 have none yet; the next run covers them:

| Rule | File |
| --- | --- |
| FortiGate - New Administrator Account Created | `rules/sigma/network/fortinet/fortigate/fortinet_fortigate_new_admin_account_created.yml` |
| FortiGate - Firewall Address Object Added | `rules/sigma/network/fortinet/fortigate/fortinet_fortigate_new_firewall_address_object.yml` |
| FortiGate - New Firewall Policy Added | `rules/sigma/network/fortinet/fortigate/fortinet_fortigate_new_firewall_policy_added.yml` |
| FortiGate - New Local User Created | `rules/sigma/network/fortinet/fortigate/fortinet_fortigate_new_local_user_created.yml` |
| FortiGate - New VPN SSL Web Portal Added | `rules/sigma/network/fortinet/fortigate/fortinet_fortigate_new_vpn_ssl_web_portal.yml` |
| FortiGate - User Group Modified | `rules/sigma/network/fortinet/fortigate/fortinet_fortigate_user_group_modified.yml` |
| FortiGate - VPN SSL Settings Modified | `rules/sigma/network/fortinet/fortigate/fortinet_fortigate_vpn_ssl_settings_modified.yml` |
