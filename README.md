# Sigma Forge

Turn a detection intent into a validated Sigma rule with MITRE ATT&CK mapping
and breadth (false-positive) checks. By Cyberjay — detection engineering,
defensive only, fully offline.

You describe the behaviour ("powershell encoded command", "certutil download",
"shadow copy deletion") or pass a JSON spec; Sigma Forge matches it to a
catalogued technique, assembles Sigma YAML, then grades its own output:
required fields, technique-ID format, bare wildcards, very short match
strings, single-field CommandLine rules, missing allowlist filter, and
critical level on a thin selection.

## Demo (real output, `node examples/demo.mjs`)

Input is the bundled sample spec
`{"title":"Encoded PowerShell Execution","intent":"powershell encoded command spawned by Office","level":"high","author":"Cyberjay"}`:

```text
Score: 95/100
Rule is deployment-ready as a starting point — test against known-good telemetry first.
[info] MITRE ATT&CK mapping: T1059.001 — Encoded PowerShell is a common execution / defence-evasion pattern; legitimate admin scripts also use it, so allowlist known automation.
[low] No filter / allowlist block — Consider a filter selection for known-good software (updaters, admin tooling) before deploying to production.

title: Encoded PowerShell Execution
id: 00000000-0000-4000-8000-000000000000  # replace with a fresh UUID before publishing
status: test
description: 'Encoded PowerShell is a common execution / defence-evasion pattern; legitimate admin scripts also use it, so allowlist known automation.'
references:
    - https://attack.mitre.org/techniques/T1059/001/
author: Cyberjay
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: \powershell.exe
        CommandLine|contains:
            - ' -enc '
            - ' -EncodedCommand '
    condition: selection
falsepositives:
    - Legitimate administration or software automation matching the selection
level: high
tags:
    - attack.execution
    - attack.t1059.001
```

Note the honest deduction: 95, not 100, because no allowlist filter was
supplied. That grading is the point — a rule generator that always says
"perfect" teaches nothing.

## MITRE ATT&CK mapping (catalogued intents)

| Intent | Technique | Tactic |
|---|---|---|
| Encoded PowerShell | T1059.001 | Execution |
| LSASS credential dumping | T1003.001 | Credential Access |
| Certutil download/decode | T1105 | Command and Control |
| Scheduled task creation | T1053.005 | Persistence |
| Registry Run key | T1547.001 | Persistence |
| Windows service creation (7045) | T1543.003 | Persistence |
| PsExec-style remote service | T1021.002 | Lateral Movement |
| Local account creation (4720) | T1136.001 | Persistence |
| whoami/systeminfo discovery | T1033 | Discovery |
| Shadow copy deletion | T1490 | Impact |
| LOLBin proxy execution (mshta/rundll32/regsvr32) | T1218 | Defense Evasion |
| Repeated failed logons (4625) | T1110 | Credential Access |

Frameworks: MITRE ATT&CK, Sigma, NIST CSF DE.CM.

## Limitations (stated plainly)

- A starting skeleton, not a deployed detection. Test against known-good
  telemetry and tune filters before production; `status: test` says so.
- The placeholder UUID must be replaced before publishing a rule upstream.
- Sigma cannot count: the failed-logons rule needs a SIEM correlation
  threshold, and the tool says that in its finding instead of pretending.
- Intent catalogue is deliberately small and Windows-centric; unrecognised
  intents return a clearly-flagged generic skeleton (score deducted), never
  a confident fake.
- No Sigma backend conversion (Splunk/KQL/etc.) — use `sigma-cli`/pySigma
  downstream; this tool covers authoring + quality checks.

## 60-second interview demo script

1. (0–10s) "Detection engineering is mostly false-positive management, so I
   built a Sigma authoring tool that grades its own rules." Run the demo.
2. (10–25s) Point at 95/100: "It deducts for the missing allowlist filter —
   encoded PowerShell is also how admins automate, and the rule has to say
   how you'll handle that."
3. (25–40s) Feed a bare-wildcard selection live; show the critical
   "overly broad" finding and score drop. "This is the check that stops a
   rule paging the whole SOC at 3 a.m."
4. (40–55s) Show the ATT&CK tag + reference and the `status: test` field:
   "Mapped, sourced, and honest that it needs telemetry testing first."
5. (55–60s) "Zero dependencies, 8 tests, CI on Node 20/22 — `npm test`."

## Run it

```bash
npm test            # Node's built-in runner, zero dependencies
node examples/demo.mjs
```

Requires Node >= 20. No build step, no network calls, no dependencies.

## License

MIT — see `LICENSE`. Built by Cyberjay. Defensive / authorised use only.
