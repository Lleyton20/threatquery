# ThreatQuery

**SQL-based threat hunting over synthetic security telemetry.**

ThreatQuery generates a realistic SQLite database of security telemetry —
authentication events, process executions, DNS queries, and HTTP requests
for a small fictional company over 14 days (~5,200 events). Six attack
patterns are planted inside the benign noise. A library of documented SQL
"hunts" then goes looking for them, the way a detection & response analyst
hunts through logs with KQL or Splunk SPL — except here everything is
plain SQL against SQLite, with zero infrastructure.

![Demo report](images/demo_report.png)

## Quick start

Requires Python 3.10+. The runtime uses **only the standard library**
(`sqlite3`); `pytest` is needed only to run the tests.

```bash
# One command: generate the data, run all hunts, print the report
python demo.py

# Or step by step:
python generate_data.py          # writes data/telemetry.db
python run_hunts.py              # runs hunts/*.sql against it
python run_hunts.py --save results.md

# Tests (11 end-to-end tests: generator + every hunt + planted findings)
pip install -r requirements.txt
python -m pytest
```

The dataset is generated from a fixed seed, so every run — and every test —
sees exactly the same events and the same findings.

## What "threat hunting" means here

Threat hunting is hypothesis-driven: instead of waiting for an alert, the
analyst states what attacker behavior *would look like in the logs if it
were happening*, writes a query for exactly that shape, and reviews what
comes back. Every hunt in `hunts/` is a single `.sql` file whose header
documents:

- **Hypothesis** — the behavior being looked for, and why it indicates an attack
- **MITRE ATT&CK mapping** — the technique(s) the behavior corresponds to
- **True positive vs. benign** — what a real hit looks like, and the
  innocent explanations that must be ruled out

## Schema

![Schema and hunt mapping](images/schema_diagram.png)

Four tables, one row per event, timestamps stored as ISO text
(`YYYY-MM-DD HH:MM:SS`) so SQLite date functions work directly:

| Table | One row is… | Key columns |
|---|---|---|
| `auth_events` | a logon attempt against a host | `user_name`, `host`, `src_ip`, `auth_type`, `success` |
| `process_events` | a process starting on a host | `host`, `user_name`, `process`, `parent_process`, `cmdline` |
| `dns_queries` | a DNS lookup by a host | `host`, `user_name`, `query_name`, `domain`, `query_type` |
| `http_requests` | an HTTP request by a host | `host`, `user_name`, `method`, `domain`, `url`, `user_agent`, `status`, `bytes_out` |

The environment: 13 interactive users, 2 service accounts, 6 workstations,
a laptop, and 5 servers (`SRV-WEB-01`, `SRV-FILE-01`, `DB-PROD-01`,
`DC-01`, `VPN-GW-01`). Benign activity follows office rhythms — business
hours, home workstations per user, a DBA who only touches the database
during the day.

```mermaid
flowchart LR
    subgraph DB["SQLite telemetry"]
        A[auth_events]
        P[process_events]
        D[dns_queries]
        H[http_requests]
    end
    H --> H1["01 Beaconing · T1071.001"]
    A --> H2["02 Password Spraying · T1110.003"]
    A --> H3["03 Lateral Movement · T1021"]
    D --> H4["04 DNS Tunneling · T1071.004"]
    A --> H5["05 Off-Hours DB Access · T1078"]
    P --> H6["06 Suspicious Parents · T1204.002"]
```

## The hunts — and what they found

### 01 · Beaconing — `http_requests` → T1071.001
*Idea:* malware phones home on a timer. Human browsing is irregular; a
timer is not. The hunt uses a `LAG()` window function to compute the
interval between consecutive requests per host+domain, then keeps pairs
with ≥40 intervals whose interval spread is within 35% of the mean **and**
whose domain is contacted by at most 2 hosts in the whole fleet (this
second filter is what removes legitimate software-update pollers).
**Found:** `WS-104` made **720 requests to `syncstat.net`**, average
interval exactly 300s (min 288, max 312), and no other host in the fleet
ever touched the domain.

### 02 · Password spraying — `auth_events` → T1110.003
*Idea:* spraying tries one password against *many* accounts, so per-user
failure counts stay under lockout thresholds. A self-join builds sliding
30-minute windows per source IP and counts **distinct usernames**.
**Found:** external IP `203.0.113.77` targeted **14 distinct VPN accounts
in ~15 minutes** — 13 failures and **1 success (`b.kim`)**, i.e. the spray
found a valid password and that account is compromised.

### 03 · Lateral movement — `auth_events` → T1021
*Idea:* a stolen credential pivots. The hunt counts **distinct target
hosts per user inside a sliding 60-minute window** (normal users: 1–2;
even the DBA tops out at 3).
**Found:** `j.okafor` authenticated to **9 distinct hosts in ~35 minutes
starting 02:12** — every workstation class, the file and web servers, the
domain controller, and the production database.

### 04 · DNS tunneling — `dns_queries` → T1071.004 / T1048.003
*Idea:* data smuggled out through DNS is encoded into subdomain labels,
which become far longer than any real hostname label ("www", "api").
The hunt measures the **first label length** of every query and groups
the long ones by host and parent domain.
**Found:** `LAP-201` issued **120 TXT queries** to `dnstx.net` with
**48-character labels** in about two hours — a textbook exfiltration
channel. No benign query in the dataset has a first label over 8
characters.

### 05 · Off-hours database access — `auth_events` → T1078 / T1005
*Idea:* the production database has a rhythm — the app service account
and the DBA, business hours only. The hunt lists successful interactive
logons to `DB-PROD-01` between 21:00 and 06:00, excluding service
accounts.
**Found:** `d.osei` — not a DBA — opened sessions at **02:31 and 03:31 on
two separate nights**, plus one 02:42 hit that is `j.okafor`'s lateral
movement passing through the database (real hunts overlap like this).

### 06 · Suspicious parent processes — `process_events` → T1204.002 / T1059.001
*Idea:* lineage is hard to fake. Office apps and the IIS worker process
have no legitimate reason to spawn shells, so a small list of
"impossible" parent→child pairs is extremely high-signal.
**Found:** exactly 2 events in 1,038 process rows —
`winword.exe → powershell.exe` with a base64-encoded command line (a
malicious macro on `WS-103`, which then used `certutil.exe` to pull a
payload from the same `syncstat.net` domain as the beacon), and
`w3wp.exe → cmd.exe /c whoami` on the web server (a web shell).

## MITRE ATT&CK mapping

| Hunt | Tactic | Technique |
|---|---|---|
| 01 Beaconing | Command and Control | T1071.001 Application Layer Protocol: Web Protocols |
| 02 Password Spraying | Credential Access | T1110.003 Brute Force: Password Spraying |
| 03 Lateral Movement | Lateral Movement | T1021 Remote Services |
| 04 DNS Tunneling | Command and Control / Exfiltration | T1071.004 DNS · T1048.003 Exfiltration Over Unencrypted Non-C2 Protocol |
| 05 Off-Hours DB Access | Persistence / Collection | T1078 Valid Accounts · T1005 Data from Local System |
| 06 Suspicious Parents | Execution | T1204.002 User Execution: Malicious File · T1059.001 PowerShell · T1105 Ingress Tool Transfer |

## Project layout

```
demo.py               one-command demo (generate -> hunt -> report)
generate_data.py      CLI: build data/telemetry.db
run_hunts.py          CLI: run all hunts, optionally save the report
threatquery/
  generator.py        synthetic telemetry + planted attacks (seeded, stdlib)
  hunts.py            hunt loading, header-metadata parsing, execution
  report.py           plain-text table formatting
hunts/                six documented .sql hunts
tests/                pytest: dataset sanity + every planted attack is found
tools/make_images.py  regenerates the two README images from real output
images/               demo_report.png, schema_diagram.png
```

## Design decisions

- **Stdlib only at runtime.** `sqlite3` ships with Python; there is
  nothing to install, no server to run, and the demo works from a fresh
  clone in seconds.
- **Deterministic data.** A fixed RNG seed means the hunts, tests, demo,
  and screenshots all describe the same dataset. Change `--seed` in
  `generate_data.py` and the noise changes — the planted attacks (and the
  findings) do not.
- **Hunts are data, not code.** Each hunt is a self-contained `.sql` file
  with its reasoning in the header. Adding a hunt means dropping a new
  file into `hunts/`; the runner picks it up automatically.
- **Sliding windows via self-joins.** SQLite has no time-series
  primitives, so "many hosts in an hour" is expressed as a self-join on
  `ts >= a.ts AND ts < a.ts + 60 minutes` — portable and readable.
- **Interval statistics via window functions.** Beaconing regularity is
  computed with `LAG()` + aggregation rather than post-processing in
  Python, keeping the hunt itself pure SQL.

## Limitations

- The telemetry is synthetic and much cleaner than real logs: no missing
  fields, no clock skew, no log loss, and timestamps are perfectly
  ordered. Real hunting spends half its effort on data quality.
- Thresholds (40 intervals, 8 users, 6 hosts, 30-char labels) are tuned
  to this dataset's scale. On a real fleet they would be derived from
  baselines, and every hunt would need allow-listing for known admins,
  scanners, and monitoring tools.
- The generator models a Windows/Linux mixed fleet with simplified
  process trees; it does not attempt realistic per-application log
  formats (Sysmon, Zeek, etc.).
- Hunts detect the *shape* of an attack, not intent — each result still
  needs the analyst review described in the hunt headers.
