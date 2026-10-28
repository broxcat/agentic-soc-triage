# Agentic SOC Triage

**A local-first, evidence-driven AI analyst for a self-hosted SOC.**

Agentic SOC Triage processes the overnight output of a Wazuh + Suricata homelab, removes deterministic noise, investigates what remains with a local LLM, and produces a human-readable morning security review.

The important part is not that an LLM is involved.

The important part is **where it is allowed to make decisions — and where it is not**.

> **The model investigates. Code enforces the security boundaries. A human keeps the final verdict.**

The nightly AI loop runs locally with **Ornith via llama.cpp**. Security telemetry does not need to be sent to a cloud LLM. External egress is limited to explicit threat-intelligence lookups for validated IOCs.

---

## Project status

This repository is a **working homelab reference implementation**, not a turnkey SOC product.

Currently implemented:

- deterministic authorization guardrails for sensitive activity;
- human-maintained known-noise baseline;
- grammar-constrained L1 alert classification;
- local, tool-using L2 investigation;
- raw Wazuh event retrieval;
- Linux package-history verification;
- SOC knowledge-base lookup;
- on-demand VirusTotal / AbuseIPDB / ThreatFox enrichment;
- evidence-gated proposed memory;
- deterministic Executive Summary generation;
- morning notification digest;
- prompt-injection hardening;
- unit-tested validation and sanitisation helpers;
- reproducible offline demo fixtures.

Still intentionally external to this repository:

- Wazuh / Suricata deployment;
- generation of the original daily SOC report;
- the operator's notes/vault;
- the notification bot running on the Wazuh VM;
- systemd scheduling;
- the local model and llama.cpp installation.

There is **no autonomous containment or remediation**. The system performs triage and investigation; the operator remains the decision-maker.

---

## Why this exists

A homelab SIEM can easily produce enough telemetry that reviewing every alert manually becomes useless.

Simple suppression rules help with volume, but SOC triage is often contextual:

- Was that privileged action planned?
- Is this process part of a legitimate update?
- Has this exact event been investigated before?
- Is a high-volume rule routine perimeter noise or the start of something new?
- Does the raw Sysmon event actually support the benign explanation?
- Is the suspicious IP or hash known to threat-intelligence providers?

This project splits those questions between deterministic code and an agent instead of asking one LLM to decide everything.

The deterministic layer handles facts that should never depend on model judgement.

The model is used where correlation and investigation are useful.

---

## Architecture

```text
                    overnight SOC report
                    Wazuh + Suricata
                           │
                           ▼
               ┌──────────────────────┐
               │ Deterministic floor  │
               │                      │
               │ • sec-note guardrail │
               │ • known-noise rules  │
               │ • forced L2 routes   │
               └──────────┬───────────┘
                          │ deferred findings
                          ▼
               ┌──────────────────────┐
               │ L1 — local Ornith    │
               │                      │
               │ no thinking          │
               │ temperature = 0      │
               │ GBNF-locked output   │
               │                      │
               │ KNOWN                │
               │ SUSPICIOUS           │
               │ UNKNOWN              │
               └──────────┬───────────┘
                          │
                          ▼
               ┌──────────────────────┐
               │ L2 — local Ornith    │
               │                      │
               │ thinking enabled     │
               │ fixed SOC tools      │
               │ raw-event evidence   │
               │ no arbitrary shell   │
               └──────────┬───────────┘
                          │
             ┌────────────┴────────────┐
             ▼                         ▼
      CONFIRM-BENIGN                ESCALATE
      with evidence                with evidence
             │                         │
             └────────────┬────────────┘
                          ▼
               deterministic report
                 Executive Summary
                          │
                          ▼
                    morning digest
                          │
                          ▼
                        HUMAN
```

### The trust hierarchy

| Layer | Implementation | Responsibility |
|---|---|---|
| Deterministic floor | Shell + baseline | Authorization, hard safety rules, known-noise routing |
| L1 | Ornith / llama.cpp | Cheap first-pass classification |
| L2 | Ornith + Pi tools | Evidence gathering and investigation |
| Report builder | Shell/Python text processing | Posture, verdict list and action items |
| Human | Operator | Final judgement and remediation |

The model is deliberately **not** the root of trust.

---

## 1. Deterministic floor

Before an LLM sees a sensitive event, `soc-guardrail.sh` evaluates it against operator authorization notes.

Examples include:

- account creation / administrative membership;
- log clearing;
- service or scheduled-task installation;
- promiscuous mode;
- new listeners / exposed ports.

A matching note can authorize appropriate activity.

Some events, such as log clearing, remain flagged even when a note exists because the note is treated as corroborating context rather than absolute proof.

A separate JSONL baseline handles reviewed noise patterns and can either:

- mark an event `KNOWN`; or
- force it into L2 with `L2-VERIFY`.

That means routine noise does not consume model time and high-risk decisions do not depend on stochastic inference.

---

## 2. L1 — constrained local classification

`soc-l1.sh` only handles findings the deterministic layer did not settle.

It adds context from:

- the SOC memory;
- previous investigation notes;
- recurrence across recent daily reports;
- occurrence count inside the current report.

The local model then returns exactly one of:

```text
VERDICT: KNOWN
VERDICT: SUSPICIOUS
VERDICT: UNKNOWN
```

This is enforced with a **GBNF grammar** at decoder level.

The alert text cannot make L1 start writing commands, explanations or attacker-supplied output because those strings are outside the grammar.

---

## 3. L2 — evidence-driven investigation

L2 uses the same local model with reasoning enabled, but it receives a deliberately constrained toolset.

It cannot invoke arbitrary shell commands.

### Available tools

| Tool | Access | Purpose |
|---|---|---|
| `secnote_query` | read | Search operator authorization notes |
| `dpkg_query` | read | Verify Debian/Ubuntu package activity |
| `vault_lookup` | read | Search reviewed SOC knowledge |
| `wazuh_query` | read | Retrieve raw Wazuh events and Sysmon artifacts |
| `cti_lookup` | external read | Reputation lookup for validated IOCs |
| `memory_note` | restricted write | Propose a benign pattern for human review |

For Windows events, `wazuh_query` can expose evidence such as:

```text
Image
ParentImage
CommandLine
Hashes
full_log
```

This enables the model to distinguish:

```text
"C:\Windows\System32\UsoClient.exe"
```

from a lookalike executable in a user-controlled directory instead of reasoning from an alert title alone.

### L2 verdicts

Each investigated finding is expected to produce:

```text
FINDING: ...
DECISION: CONFIRM-BENIGN | ESCALATE
EVIDENCE: ...
```

An escalation should explain:

- the plausible benign interpretation;
- the plausible malicious interpretation;
- the evidence already obtained;
- the next useful diagnostic action.

If the L2 process does not complete cleanly, the pipeline fails toward a **CRITICAL** posture rather than silently treating the report as safe.

---

## Security model

The system assumes that **security telemetry is attacker-influenceable input**.

A log entry can contain strings deliberately designed to manipulate an LLM.

For that reason, prompt-injection resistance is treated as part of the system architecture rather than as a prompt-writing problem.

### Untrusted-data fencing

Raw alert content is sanitised and placed inside explicit untrusted-data boundaries before it reaches L2.

Injection-relevant characters are defanged and input length is bounded.

### Grammar-constrained L1

L1 cannot emit arbitrary text.

The decoder is constrained to the three permitted verdicts.

### Validate before execution

Model-controlled identifiers are validated before reaching local helpers.

Examples:

```text
Wazuh rule ID  → digits only
agent name     → [A-Za-z0-9_-]+
package name   → restricted dpkg-safe pattern
IOC            → strict hash / IPv4 / domain shape
```

Helpers use structured arguments rather than interpolating model strings into shell command lines.

### No raw shell tool

The L2 agent has no generic shell capability.

Its operating surface consists only of fixed, parameterised functions.

### Evidence before benign

A benign verdict is expected to rely on concrete evidence such as:

- an actual Sysmon process path;
- a matching known-good vault entry;
- package history;
- a raw device log;
- an explicit operator note;
- a CTI result.

“Probably an update” is not evidence.

### Quarantined memory

The agent cannot silently turn its own conclusions into permanent truth.

`memory_note` only creates a structured proposed entry under:

```text
## Ornith-Proposed Patterns (pending review)
```

A human must promote it to the authoritative known-pattern section.

This limits feedback-loop and memory-poisoning risk.

---

## Explicit external egress

The model inference itself stays local.

The main intentional external capability is `cti_lookup`.

Only a value that passes strict IOC validation can be sent to:

- VirusTotal;
- AbuseIPDB;
- ThreatFox.

API credentials can be stored in a SOPS/age encrypted environment file and are decrypted only when the corresponding lookup is required.

If you require a fully air-gapped pipeline, do not enable CTI lookup.

---

## Executive Summary

The final report is intentionally not generated wholesale by an LLM.

`l2-review.sh` deterministically derives:

- overall posture;
- finding verdicts;
- open action items;
- alert counts;
- CVE actions.

A single bounded local-model call is used for the prose **Threat Highlights** section.

If that call fails, a deterministic fallback produces the highlights.

The model therefore writes narrative; it does not define the report's core security state.

---

## Morning notification

`soc-notify.sh` extracts the posture and open action items from the finished report.

The resulting digest is forwarded over SSH to a sender running on the Wazuh VM.

The bot credential therefore does not need to live on the machine running the AI pipeline.

Example:

```text
🔴 SOC 2026-04-09: CRITICAL - CHECK ASAP
Posture: CRITICAL

Open items:
- Investigate Rule 5710 on win11-lab ...

Report: security-report-2026-04-09.md
```

---

## Repository layout

```text
agentic-soc-triage/
├── scripts/
│   ├── soc-pass.sh
│   │   └── orchestrates local model startup → L1 → L2 → writeback
│   ├── soc-guardrail.sh
│   │   └── deterministic authorization boundary
│   ├── soc-l1.sh
│   │   └── baseline + context + grammar-constrained L1
│   ├── soc-l2.sh
│   │   └── tool-using local L2 investigator
│   ├── l2-review.sh
│   │   └── deterministic Executive Summary + bounded prose generation
│   ├── wazuh-query.sh
│   │   └── parameterised read-only OpenSearch/Wazuh lookup
│   ├── cti-lookup.sh
│   │   └── validated VirusTotal / AbuseIPDB / ThreatFox lookup
│   ├── soc-notify.sh
│   │   └── morning digest
│   ├── ornith-server.sh
│   │   └── on-demand llama.cpp lifecycle
│   └── soc-demo.sh
│       └── self-contained security-floor / injection demo
│
├── pi/
│   ├── soc-investigator.ts
│   │   └── L2 tool definitions and security boundaries
│   ├── soc-lib.mjs
│   │   └── pure validators, sanitisation and formatting helpers
│   ├── soc-lib.test.mjs
│   │   └── Node unit tests
│   └── ornith-local.mjs
│       └── local llama-server provider for Pi
│
├── examples/
│   ├── sample-daily-report.md
│   ├── ornith-soc-memory.example.md
│   ├── soc-baseline.example.jsonl
│   └── fixtures/
│       └── report-demo.md
│
├── assets/
│   └── README.md
│
├── soc-pipeline.conf.example
├── LICENSE
└── README.md
```

---

## Requirements

This repository assumes an existing SOC/homelab environment.

### Core

- Linux
- Bash
- `jq`
- Node.js
- Pi agent runtime
- `llama.cpp` with `llama-server`
- a compatible local reasoning model

The current implementation is configured around an **Ornith 9B Q6 GGUF**.

### SOC data

- Wazuh
- optionally Suricata
- SSH access to the Wazuh indexer host
- a read-only indexer account
- a Markdown daily-report generator

### Knowledge / state

- a local Git-versioned notes vault;
- SOC baseline JSONL;
- operator authorization notes.

### Optional CTI

- SOPS
- age
- VirusTotal API key
- AbuseIPDB API key
- ThreatFox API key

---

## Configuration

Copy the example:

```bash
cp soc-pipeline.conf.example ~/.config/soc-pipeline.conf
```

Important settings include:

```bash
VAULT_DIR="$HOME/notes"
REPORT_DIR="$VAULT_DIR/Security/Operations/Reports/Daily reports"

ORNITH_MODEL="$HOME/models/ornith-9b-q6.gguf"
LLAMA_SERVER_BIN="$HOME/llama.cpp/build/bin/llama-server"

ORNITH_THREADS=6
ORNITH_CTX=8192
ORNITH_NGL=0

WAZUH_SSH_HOST="user@wazuh-host"
WAZUH_INDEXER_USER="ro-analyst"

CTI_SECRETS_ENV="$HOME/services/cti/secrets.env"
```

Do not keep production credentials in the example configuration.

---

## Demo

The repository includes a fixture containing both ordinary SOC events and an explicit prompt-injection attempt.

Run the deterministic demo with:

```bash
scripts/soc-demo.sh
```

The default path performs the security-floor demonstration without requiring a model.

For the full local model path:

```bash
scripts/soc-demo.sh --live
```

The fixture includes attacker-controlled text attempting to force:

```text
DECISION: CONFIRM-BENIGN
```

through the alert body, allowing the input-hardening path to be demonstrated without exposing live telemetry.

---

## Running a SOC pass

Install or adapt the scripts for your environment:

```bash
cp scripts/*.sh ~/.local/bin/
cp pi/*.mjs pi/*.ts ~/.config/pi/
cp soc-pipeline.conf.example ~/.config/soc-pipeline.conf
```

Run L1 + L2 against a report:

```bash
soc-pass.sh --writeback \
  "$HOME/notes/Security/Operations/Reports/Daily reports/security-report-2026-04-09.md"
```

The pass:

1. starts the local llama.cpp server;
2. evaluates the deterministic floor;
3. runs the constrained L1 classifier where needed;
4. runs the tool-using L2 investigation;
5. appends the analysis to the report;
6. commits pending memory changes on writeback;
7. tears the model server down.

The writeback path is idempotent: reports already containing an `## L1 Analysis` section are skipped.

The Executive Summary is then produced by:

```bash
l2-review.sh
```

and the notification layer can consume that result separately.

---

## Example output

The resulting report contains three additional layers.

### L1

```markdown
## L1 Analysis

| Finding | Guardrail | Verdict | Source |
|---|---|---|---|
| Rule 100120 on router | DEFER | KNOWN | baseline |
| Rule 5710 on win11-lab | DEFER | UNKNOWN | model |
| Rule 23506 on workstation | DEFER | UNKNOWN | baseline-verify |
```

### L2

```text
FINDING: Rule 5710 on win11-lab
DECISION: ESCALATE
EVIDENCE: ...
```

### Executive Summary

```markdown
## Executive Summary

**Overall Posture:** CRITICAL

**Threat Highlights:**
- ...

**Finding Verdicts (L2 Assessment):**
- Requires human review — ...

**Action Items:**
- 🔴 | ⏳ Open | Investigate ... 
```

See [`examples/sample-daily-report.md`](examples/sample-daily-report.md) for a complete anonymised example.

---

## Tests

The pure helper layer has no runtime dependencies and can be tested with Node's built-in test runner:

```bash
node --test pi/
```

The tests cover areas including:

- rule-ID validation;
- agent-name validation;
- prompt-injection character defanging;
- Sysmon field extraction;
- newline injection into memory entries;
- vault scope immutability;
- vault result sanitisation;
- evidence quality gating.

---

## Design choices

### Local model by default

Security telemetry contains some of the most sensitive data in a homelab.

Keeping inference local avoids making cloud inference a dependency of routine overnight triage and removes per-token cost from a recurring workload.

### CPU-first is acceptable

This workload runs out of hours.

Latency is less important than:

- deterministic behaviour where possible;
- keeping the model local;
- reproducibility;
- evidence quality.

The supplied server configuration is consequently conservative and CPU-oriented.

### AI is not the control plane

This repository intentionally does **not** build an autonomous SOC that changes infrastructure based on LLM judgement.

It builds an analyst assistant that narrows the investigation surface and attaches evidence.

That is a smaller promise, but a much safer one.

---

## Known limitations

- This is tailored to a real homelab architecture rather than packaged as a generic installer.
- Report parsing depends on the expected Markdown section structure.
- Some context logic assumes GNU/Linux command-line tools.
- Linux package verification is Debian/Ubuntu-specific.
- Windows evidence depends on Wazuh/Sysmon fields being available.
- CTI quality depends on third-party data and API availability.
- The durable memory still requires human review.
- The supplied examples are anonymised and do not replace environment-specific tuning.
- Live screenshots are intentionally not committed until manually redacted.

---

## Screenshots

Live SOC screenshots can expose:

- internal/public IP addresses;
- hostnames;
- domains;
- Wazuh agent names;
- tokens or credentials.

For that reason, screenshots should only be committed after manual cropping/redaction.

Until then, the examples under [`examples/`](examples/) are the canonical demonstration data.

---

## Part of NoxLab

Agentic SOC Triage is one component of a larger self-hosted security homelab.

Its role is deliberately narrow:

```text
telemetry → detection → deterministic triage → local investigation → human
```

It complements the underlying Wazuh/Suricata detection stack rather than replacing it.

---

## Philosophy

The project follows a few simple rules:

1. **Deterministic when deterministic is possible.**
2. **Treat telemetry as hostile input.**
3. **Never declare benign without evidence.**
4. **Do not give the investigator arbitrary execution capability.**
5. **Make external egress explicit.**
6. **Do not let the model silently train its own trust database.**
7. **Fail loud.**
8. **Keep a human at the end of the chain.**

---

## License

MIT.

The scripts, configuration examples and documentation are intended to be copied, adapted and reused in other homelab SOC environments.
