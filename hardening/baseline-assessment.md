# Windows Security Baseline Assessment

Use this worksheet to record evidence from the target host. Select a benchmark matching the exact Windows Server version and role. Do not apply baseline settings automatically to production systems.

## Assessment metadata

| Field | Value |
|---|---|
| Assessment ID |  |
| Hostname |  |
| Windows edition and version |  |
| Build number |  |
| Server role | Domain controller / Member server / Standalone server / Other |
| Assessment date (UTC) |  |
| Assessor |  |
| Approved scope reference |  |
| Benchmark title and version |  |
| Baseline profile | Level 1 / Level 2 / Microsoft baseline / Other |
| Change approval reference |  |

## Status definitions

- **Pass:** Evidence shows the control is implemented as required by the selected baseline.
- **Fail:** Evidence shows the control does not meet the selected requirement.
- **Not assessed:** The control was not checked.
- **Not applicable:** The control does not apply to this host role or configuration. Record why.
- **Needs validation:** Evidence is incomplete or a business dependency must be checked.

A missing value or unavailable query is not a Pass.

## Control assessment

| Control area | Evidence to collect | Status | Evidence reference | Business dependency / exception | Recommendation | Owner | Approval / ticket |
|---|---|---|---|---|---|---|---|
| Account policy | Password and lockout policy settings | Not assessed |  |  |  |  |  |
| Authentication | MFA availability for remote and privileged access | Not assessed |  |  |  |  |  |
| Privileged groups | Membership and business justification | Not assessed |  |  |  |  |  |
| User rights | Local and domain user rights assignments | Not assessed |  |  |  |  |  |
| Audit policy | Account, logon, policy change and object access auditing | Not assessed |  |  |  |  |  |
| Windows Firewall | Domain, Private and Public profile configuration | Not assessed |  |  |  |  |  |
| Inbound rules | Enabled inbound allow rules and business owners | Not assessed |  |  |  |  |  |
| SMB protocol | SMB1 status and SMB2/3 dependencies | Not assessed |  |  |  |  |  |
| SMB signing | Server and client signing configuration | Not assessed |  |  |  |  |  |
| SMB encryption | Share and server encryption requirements | Not assessed |  |  |  |  |  |
| Remote administration | RDP, WinRM, remote management scope and authentication | Not assessed |  |  |  |  |  |
| Services | Unnecessary services and exposed listeners | Not assessed |  |  |  |  |  |
| Patching | OS and application security update status | Not assessed |  |  |  |  |  |
| Endpoint protection | Antivirus health, signatures and recent detections | Not assessed |  |  |  |  |  |
| Logging | Event collection, retention and time synchronization | Not assessed |  |  |  |  |  |
| Backup | Backup coverage, isolation, retention and restore test | Not assessed |  |  |  |  |  |

## Finding record

Create one record for each verified finding.

| Field | Required detail |
|---|---|
| Finding ID | Unique identifier such as IAM-001 or WIN-001 |
| Title | Short, factual statement |
| Affected asset | Hostname or system identifier, kept confidential where necessary |
| Evidence | Command output, event ID, configuration export or screenshot reference |
| Requirement | Exact benchmark or internal requirement |
| Observed state | What the evidence shows |
| Risk | Confidentiality, integrity, availability or operational impact |
| Severity | Critical / High / Medium / Low / Informational, with rationale |
| Confidence | Confirmed / Likely / Needs validation |
| Recommendation | Proposed corrective action |
| Dependencies | Applications, users, integrations or legacy systems affected |
| Owner | Responsible business or technical owner |
| Approval | Change reference and approver |
| Retest result | Pass / Fail / Not retested |
| Closure evidence | Reference to post-change evidence |

## Change safety checklist

Before a production hardening change:

- [ ] The finding is confirmed and reproducible.
- [ ] The target host role and application dependencies are understood.
- [ ] The change is approved by the service owner and change authority.
- [ ] A configuration backup or rollback method is available.
- [ ] The implementation window and user impact are agreed.
- [ ] A test plan and success criteria are documented.
- [ ] Access to the system will remain available during the change.
- [ ] The change is performed in a pilot or staged rollout where feasible.
- [ ] Post-change validation is completed.
- [ ] Evidence and exceptions are recorded.

## Summary

| Metric | Result |
|---|---|
| Controls assessed |  |
| Pass |  |
| Fail |  |
| Not assessed |  |
| Not applicable |  |
| Needs validation |  |
| Critical findings |  |
| High findings |  |
| Medium findings |  |
| Low findings |  |
| Approved fixes completed |  |
| Open exceptions |  |

## Interpretation

This assessment records the state observed at a point in time. It is not a certification or guarantee that the system is secure. State the scope, limitations, benchmark version, evidence sources, and any controls that could not be assessed.
