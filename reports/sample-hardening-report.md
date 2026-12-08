# Sample Windows Hardening Assessment Report

> Synthetic example for demonstrating report structure only. The values below are fictional and are not findings about any real organization.

## 1. Assessment details

| Field | Example value |
|---|---|
| Assessment ID | DEMO-WIN-001 |
| Environment | Isolated Windows lab |
| Assessment date | 2025-01-15 |
| Host role | Example member server |
| Baseline | Example benchmark selected for the lab OS and role |
| Method | Read-only configuration queries and documented comparison |

## 2. Executive summary

The demonstration reviewed selected firewall, SMB, account, audit, and remote administration settings. The exercise did not apply hardening changes. Results below are synthetic examples.

## 3. Example observations

| Finding ID | Area | Example observation | Business risk to evaluate | Recommended next step |
|---|---|---|---|---|
| DEMO-WIN-001 | Firewall | One enabled inbound allow rule had no owner recorded in the example inventory | Unneeded inbound exposure may increase attack surface | Confirm business owner, source scope and service dependency |
| DEMO-WIN-002 | SMB | SMB1 was reported enabled in the example lab output | Legacy protocol use may expose the host to known weaknesses | Identify dependencies, test compatibility, then propose removal if unused |
| DEMO-WIN-003 | SMB permissions | One example share had a broad access entry | Excessive data access may affect confidentiality | Compare share ACL and NTFS ACL with data owner requirements |
| DEMO-WIN-004 | Logging | Required event collection had not been validated | Identity changes may not be visible centrally | Validate audit policy, agent collection and Wazuh rules |

These are synthetic examples. Confirm each condition with actual evidence before recording it as a finding.

## 4. Evidence register

| Evidence ID | Description | Source |
|---|---|---|
| DEMO-WIN-EV-001 | Firewall profiles and inbound allow rules | `firewall-audit.ps1` |
| DEMO-WIN-EV-002 | SMB server and client settings | `smb-audit.ps1` |
| DEMO-WIN-EV-003 | Selected benchmark comparison | `baseline-assessment.md` |
| DEMO-WIN-EV-004 | Event collection validation | Wazuh dashboard and Windows event logs |

## 5. Change control record

| Change ID | Proposed change | Approval | Rollback method | Validation result |
|---|---|---|---|---|
| DEMO-CHG-001 | Example only | Not applicable | Not applicable | Not performed |

No production changes were performed as part of this sample report.

## 6. Recommended management decisions

1. Confirm the required inbound services with application and infrastructure owners.
2. Review SMB dependencies before changing protocol or signing settings.
3. Compare both SMB share permissions and NTFS permissions.
4. Select a Windows security baseline matching the exact OS version and server role.
5. Schedule approved changes in a maintenance window and retest business applications.
6. Confirm central event collection before relying on Wazuh alerts.

## 7. Limitations

A local firewall rule inventory does not prove a service is reachable from the network. An SMB share ACL does not establish effective file access without NTFS ACL analysis. A baseline assessment is not a certification and must list controls that were not assessed.
