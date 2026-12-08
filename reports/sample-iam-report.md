# Sample IAM Assessment Report

> Synthetic example for demonstrating report structure only. The values below are fictional and are not findings about any real organization.

## 1. Assessment details

| Field | Example value |
|---|---|
| Assessment ID | DEMO-IAM-001 |
| Environment | Isolated Windows lab |
| Assessment date | 2025-01-15 |
| Scope | One lab server and two lab endpoints |
| Identity model | Example Active Directory domain |
| Method | Read-only PowerShell inventory and owner review |

## 2. Executive summary

The demonstration assessment reviewed account inventory, selected privileged group membership, service identity documentation, and account ownership. No production systems or real organization identities were assessed.

## 3. Example observations

| Finding ID | Observation | Evidence | Suggested treatment | Status |
|---|---|---|---|---|
| DEMO-IAM-001 | One lab privileged group member had no owner recorded in the example access register | Synthetic access-review row | Confirm owner and business need | Example only |
| DEMO-IAM-002 | One lab service identity had no documented service owner | Synthetic service account register | Assign an owner and document dependencies | Example only |
| DEMO-IAM-003 | Local administrator membership was not included in the initial domain group export | Lab scope review | Run local group audit on each in-scope endpoint | Example only |

These rows demonstrate report formatting. They must not be copied into a real assessment as factual findings.

## 4. Evidence register

| Evidence ID | Description | Source | Stored location |
|---|---|---|---|
| DEMO-EV-001 | Domain discovery JSON | `domain-discovery.ps1` | Synthetic lab evidence |
| DEMO-EV-002 | Local account and group exports | `local-account-audit.ps1` | Synthetic lab evidence |
| DEMO-EV-003 | Privileged membership export | `privileged-access-audit.ps1` | Synthetic lab evidence |
| DEMO-EV-004 | Approved access review | Access review template | Synthetic lab evidence |

## 5. Metrics

| Metric | Example value |
|---|---:|
| Accounts inventoried | 12 |
| Privileged groups reviewed | 5 |
| Membership rows reviewed | 7 |
| Accounts with an owner recorded | 10 |
| Open review questions | 2 |

All figures in this section are synthetic demonstration values.

## 6. Recommended management decisions

1. Require an identified business owner for each active account and service identity.
2. Review privileged memberships at an agreed recurring interval.
3. Separate daily-use and administrative identities where practical.
4. Approve a credential management approach for local administrator accounts.
5. Retest access after approved changes and retain evidence.

## 7. Limitations

This sample does not represent a complete effective-access assessment. Application permissions, file system ACLs, delegated directory rights, cloud identities, cross-forest trust paths, and third-party identity providers require separate review where they exist.
