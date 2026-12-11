# Agent Control rule-pack sync (agent-control branch)

This branch adds `defenseclaw-gateway agent-control sync`, which reads the
DefenseClaw rule-pack controls that Agent Control attaches to an agent and
writes them as one rule file of a DefenseClaw rule pack. It is built for the
deskside beta and is not merged into `main` (issue #1554).

Agent Control authors and distributes the rules. DefenseClaw's own levels
(`block_at`, `alert_at`) and mode decide block or alert. A pattern-only rule
can block a matching prompt or content; on a tool call a regex match is
detection-only, as for any pattern-only rule.

## What it reads

`GET <endpoint>/api/v1/agents/<agent>/controls?target_type=…&target_id=…&rendered_state=rendered&enabled_state=enabled`

- `--endpoint` is the Agent Control base URL, as the SDK's `server_url`
  (`https://api.<domain>/agent-control` on a Splunk AO deployment). It must be
  `https`, or `http` on a loopback address for local testing. Redirects are
  not followed.
- `--agent-name` is an agent an administrator registered once. The device
  never registers one: registering needs create permission. Agent Control's
  rules apply: 10 to 255 characters of lower case letters, digits, `:`, `_`
  or `-` (the name is trimmed and lower-cased first).
- `--target-type` (`log_stream` by default, or `agent_stream`) and
  `--target-id` name the binding target. Agent Control matches the type
  exactly, so use the spelling the binding was created with. When the
  configured spelling binds no DefenseClaw control, the sync checks the other
  spelling: if that one binds some, the sync is rejected
  (`target_type_mismatch`) instead of removing the rules in force; if it
  cannot be checked, the sync fails (`target_check_failed`).
- The API key comes from the variable `--api-key-env` names
  (`SPLUNK_AO_API_KEY` by default) and is sent in `--api-key-header`
  (`Splunk-AO-API-Key` by default). It is never printed. A project-scoped key
  is refused (HTTP 403): controls are organization-scoped, so use a
  user-level key, ideally a service account's.

## Which controls it applies

Controls without a DefenseClaw evaluator are ignored. A control with
`defenseclaw.rule_pack` is applied only if it:

- is enabled and has `execution: sdk`;
- has an empty scope (DefenseClaw applies the rules to every step);
- observes (`observe`, or `allow`, `warn` or `log`, which Agent Control
  treats as observe);
- has one condition leaf: `selector.path: "*"` and the rule-pack evaluator
  with only its name and config.

The config follows `DefenseClawRulePackConfig` in agent-control: no extra
fields; `schema_version`, `version` and `category` default to `1`, `1` and
`agent-control`; `id`, `pattern`, `title` and tags are stripped of
surrounding whitespace. A `defenseclaw.opa_policy` control is not applied by
this release and rejects the snapshot.

## Rules it writes

- One file, `rules/agent-control.yaml`, `category: agent-control`.
- Rule IDs start with `AC-`; an authored ID without it gains it
  (`WIRE-1` becomes `AC-WIRE-1`).
- Each rule gains the tags `agent-control` and `agent-control:<control id>`.
- The same rule in several controls is written once; different content under
  one ID rejects the snapshot.
- Limits: 1000 controls, 1000 rules, 1 MiB, 2048 bytes per pattern.
- The file is checked inside a copy of `--base-pack` with the 1.0.12 loader,
  so a duplicate rule ID or category, a bad pattern or a pack limit rejects
  the snapshot. Without `--base-pack` the embedded default pack is used.

## Results

| Result | Exit | `--out` |
|---|---|---|
| `changed` | 0 | replaced atomically |
| `unchanged` | 0 | not touched |
| `removed` | 0 | removed: the snapshot is valid and binds no DefenseClaw rules |
| `rejected` | 1 | not touched: a control or rule was refused |
| `failed` | 1 | not touched: Agent Control was unreachable, refused the key, or the file could not be written |

A failed or rejected sync never changes `--out`, so the rules already in
force stay in force. `--state` (by default `--out` plus `.state.json`)
records the last attempt and the last success; `agent-control status
--state …` prints it. `--dry-run` checks everything and writes nothing.
`--json` prints a versioned result.

## How GAS uses it

GAS owns DefenseClaw's `config.yaml` and rebuilds the `amd` pack on every
start, so the synced file lives outside `policies/`. A GAS timer runs the
sync with `--base-pack` set to the `amd` pack; on `changed` or `removed` GAS
rebuilds the pack with the file, re-pins its digest and rewrites the config,
and the gateway reloads it without a restart.
