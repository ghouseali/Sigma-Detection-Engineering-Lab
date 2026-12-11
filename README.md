# Sigma Detection Engineering Lab

[![Detection CI](https://github.com/ghouseali/Sigma-Detection-Engineering-Lab/actions/workflows/ci.yml/badge.svg)](https://github.com/ghouseali/Sigma-Detection-Engineering-Lab/actions/workflows/ci.yml)
![Rules](https://img.shields.io/badge/Sigma%20rules-12-blue)
![ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-v20-red)
![SIEMs](https://img.shields.io/badge/targets-Splunk%20%7C%20Sentinel%20%7C%20Defender%20XDR-informational)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Threat detections written once in [Sigma](https://sigmahq.io), mapped to
MITRE ATT&CK, converted automatically into **Splunk SPL** and **Microsoft Sentinel KQL**,
and tested in CI against **real attack recordings** before they ship.

This is how mature SOCs manage detections: as version-controlled code with review,
tests and a pipeline, instead of hand-edited searches inside one SIEM.

## Highlights

- **12 Windows detections** across credential access, persistence, stealth,
  defense impairment, discovery and command and control:
  14 ATT&CK techniques in 8 tactics ([coverage](docs/COVERAGE.md)).
- **One rule, four SIEM outputs.** Every rule compiles to Splunk SPL over Sysmon,
  Splunk CIM `tstats`, Sentinel ASIM KQL and Defender XDR KQL ([queries/](queries/)).
- **Tested against real attacks.** Each rule is replayed against its matching
  [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) recording.
  All 12 fire on their attack, and none fire on the other 11 recordings
  (about 158,000 events in total) ([results](docs/DATASET_RESULTS.md)).
- **False positive tests.** 40 unit test cases cover true positives and the benign
  admin activity each rule must ignore.
- **Up to date with ATT&CK v20.** Tags use the new *Stealth* and *Defense Impairment*
  tactics. A weekly CI run checks every technique against the live ATT&CK data and
  fails if one is revoked.
- **ATT&CK Navigator layer** generated from the rule tags
  ([layer JSON](docs/attack-navigator-layer.json)).

## How it works

```mermaid
flowchart LR
    A[Sigma rule<br/>rules/*.yml] --> B{CI pipeline}
    F[Unit fixtures<br/>TP + benign] --> B
    G[OTRF attack<br/>recordings] --> B
    B -->|sigma check + ATT&CK validation| C[Validated rule]
    C -->|pySigma| D1[Splunk SPL<br/>Sysmon + CIM]
    C -->|pySigma| D2[Sentinel KQL<br/>ASIM]
    C -->|pySigma| D3[Defender XDR KQL]
    C --> E[Coverage report<br/>+ Navigator layer]
```

The tests compile each rule to SQL with the pySigma SQLite backend and run it
against the events in an in-memory database. That means the tests exercise the
same compiled logic a SIEM runs, not a separate hand-written matcher. Windows
Security 4688 events are mapped to the Sigma field names so a rule is tested on
both Sysmon and native Windows auditing.

## Example: one rule, every SIEM

**Sigma** ([full rule](rules/windows/process_creation/proc_creation_win_rundll32_comsvcs_minidump.yml)):
LSASS memory dump through the built-in `comsvcs.dll` (ATT&CK T1003.001).

```yaml
detection:
  selection_img:
    - Image|endswith: '\rundll32.exe'
    - OriginalFileName: 'RUNDLL32.EXE'
  selection_dll:
    CommandLine|contains: 'comsvcs'
  selection_export:
    CommandLine|contains: ['MiniDump', '#24']
  condition: all of selection_*
```

**Splunk (Sysmon)**

```spl
source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 Image="*\\rundll32.exe" OR OriginalFileName="RUNDLL32.EXE" CommandLine="*comsvcs*" CommandLine IN ("*MiniDump*", "*#24*")
```

**Microsoft Sentinel (ASIM)**

```kql
imProcessCreate
| where (TargetProcessName endswith "\\rundll32.exe" or TargetProcessFileOriginalName =~ "RUNDLL32.EXE")
    and TargetProcessCommandLine contains "comsvcs"
    and (TargetProcessCommandLine contains "MiniDump" or TargetProcessCommandLine contains "#24")
```

**Defender XDR / Sentinel (Device tables)**

```kql
DeviceProcessEvents
| where (FolderPath endswith "\\rundll32.exe" or ProcessVersionInfoOriginalFileName =~ "RUNDLL32.EXE")
    and ProcessCommandLine contains "comsvcs"
    and (ProcessCommandLine contains "MiniDump" or ProcessCommandLine contains "#24")
```

## Detections

| Rule | ATT&CK | Level |
|---|---|---|
| [LSASS memory dump via comsvcs.dll](rules/windows/process_creation/proc_creation_win_rundll32_comsvcs_minidump.yml) | T1003.001 | critical |
| [NTDS.dit extraction via ntdsutil IFM](rules/windows/process_creation/proc_creation_win_ntdsutil_ifm_create.yml) | T1003.003 | high |
| [Registry hive copy via esentutl](rules/windows/process_creation/proc_creation_win_esentutl_sam_copy.yml) | T1003.002, T1003.003 | high |
| [Mshta running inline script](rules/windows/process_creation/proc_creation_win_mshta_inline_script.yml) | T1218.005 | high |
| [Regsvr32 remote scriptlet (Squiblydoo)](rules/windows/process_creation/proc_creation_win_regsvr32_remote_sct.yml) | T1218.010 | high |
| [Scheduled task running a script interpreter as SYSTEM](rules/windows/process_creation/proc_creation_win_schtasks_create_suspicious.yml) | T1053.005 | high |
| [Audit policy disabled via auditpol](rules/windows/process_creation/proc_creation_win_auditpol_disable_logging.yml) | T1685.001 | high |
| [Event log cleared or redirected via wevtutil](rules/windows/process_creation/proc_creation_win_wevtutil_log_tampering.yml) | T1685.005, T1685.001 | high |
| [Inbound firewall allow rule via netsh](rules/windows/process_creation/proc_creation_win_netsh_firewall_allow_rule.yml) | T1686 | medium |
| [File download via bitsadmin](rules/windows/process_creation/proc_creation_win_bitsadmin_transfer.yml) | T1197, T1105 | medium |
| [Run key written by a script interpreter](rules/windows/registry_set/registry_set_win_run_key_from_script_host.yml) | T1547.001 | medium |
| [Admin group enumeration via net.exe](rules/windows/process_creation/proc_creation_win_net_localgroup_admins_discovery.yml) | T1069.001, T1069.002 | low |

## Repository layout

```
rules/                 Sigma rules, by product and log source
tests/fixtures/        True positive and benign events for each rule
tests/datasets.yml     Rule to public attack recording mapping
tests/harness.py       Compiles rules to SQL and runs them over events
scripts/convert.py     Sigma to Splunk / Sentinel / Defender queries
scripts/validate.py    House style + ATT&CK checks (technique exists, not revoked, tactic matches)
scripts/coverage.py    ATT&CK coverage table and Navigator layer
scripts/replay_report.py  Hit matrix of every rule against every dataset
queries/               Generated queries, committed for review
docs/                  Generated coverage and dataset results
```

## Run it locally

```bash
python -m venv .venv && source .venv/bin/activate
make install
make validate      # sigma check + house-style and ATT&CK validation
make test          # unit tests, no network needed
make test-datasets # downloads the OTRF recordings once into .cache/
make convert coverage report
```

## Deploying the queries

- **Splunk:** paste a query from `queries/splunk_sysmon/` (raw Sysmon) or
  `queries/splunk_cim/` (needs the CIM Endpoint data model) into a saved search
  or correlation search.
- **Microsoft Sentinel:** create a scheduled analytics rule with a query from
  `queries/sentinel_asim/`, which works with any source that has an ASIM parser
  (Sysmon, Defender, Security events). Use `queries/defender_xdr/` if you use the
  Microsoft Defender XDR connector, or run it in Defender advanced hunting.

## Roadmap

- [ ] Linux and cloud rules (Azure Activity, Entra ID sign-in logs)
- [ ] Deploy rules to Sentinel as code with Terraform or Bicep
- [ ] Generate Splunk `savedsearches.conf` and Sentinel analytics rule YAML
- [ ] Correlation rules for multi-step attack chains

## About

Built by Muhammad Ghouse Ali, SOC analyst (L2) with hands-on experience in Splunk,
IBM QRadar, Cortex XSOAR and EDR. This lab shows how I write, test and ship
detections as code across Splunk and Microsoft Sentinel.

Attack data: [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) (MIT).
Conversion: [pySigma](https://github.com/SigmaHQ/pySigma).
