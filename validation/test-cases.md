# Validation Test Cases

Run tests only in a lab or during an approved maintenance window. Use dedicated test identities and groups. Do not create test users, change production group membership, alter audit policy, or modify access on production systems without written approval.

Record the test date, host, operator, change reference, expected result, actual result, and evidence location for each test.

## IAM inventory validation

| ID | Test | Safe method | Expected result | Evidence |
|---|---|---|---|---|
| IAM-VAL-01 | Domain/workgroup discovery | Run `discovery/domain-discovery.ps1` on an in-scope host | Domain membership, OS and host context are reported correctly | JSON report |
| IAM-VAL-02 | Local account inventory | Run `discovery/local-account-audit.ps1` with sufficient read permissions | Local accounts and available attributes are exported | CSV reports |
| IAM-VAL-03 | Local privileged membership | Run privileged audit in Local mode | Members of configured local security groups are reported | CSV and summary JSON |
| IAM-VAL-04 | AD privileged membership | Run in ActiveDirectory mode from a host with RSAT and approved read permissions | Recursive membership results are returned for groups that exist | CSV and query error report |
| IAM-VAL-05 | Missing group handling | Supply a group name that is known not to exist in a lab | Query error is recorded, script continues | Error CSV |

## Windows hardening audit validation

| ID | Test | Safe method | Expected result | Evidence |
|---|---|---|---|---|
| WIN-VAL-01 | Firewall profile query | Run `hardening/firewall-audit.ps1` | Profile state and enabled inbound allow rules are exported | CSV and JSON reports |
| WIN-VAL-02 | SMB configuration query | Run `hardening/smb-audit.ps1` | Available SMB server/client settings and shares are exported | JSON and CSV reports |
| WIN-VAL-03 | Read-only behavior | Record selected settings before and after script execution | No settings, rules, shares or permissions are changed by the scripts | Before/after evidence |
| WIN-VAL-04 | Permission review | Compare share access output with the share owner's approved access list | Differences are documented for owner review | Access review record |

## Wazuh event validation

Use a dedicated test account and a non-privileged test group in a lab or approved test environment. Confirm the required Windows audit subcategories are enabled by the system owner. The rule file does not enable auditing.

| ID | Test action | Expected Windows event | Expected Wazuh result |
|---|---|---:|---|
| WAZUH-VAL-01 | Create a test user | 4720 | Rule 100100 matches |
| WAZUH-VAL-02 | Enable a previously disabled test user | 4722 | Rule 100101 matches |
| WAZUH-VAL-03 | Disable a test user | 4725 | Rule 100102 matches |
| WAZUH-VAL-04 | Delete a disposable test user after evidence collection | 4726 | Rule 100103 matches |
| WAZUH-VAL-05 | Modify a test account attribute | 4738 | Rule 100104 matches |
| WAZUH-VAL-06 | Add a test account to a test security group | 4728, 4732 or 4756 depending on group scope | Rule 100110 matches |
| WAZUH-VAL-07 | Remove a test account from a test security group | 4729, 4733 or 4757 depending on group scope | Rule 100111 matches |
| WAZUH-VAL-08 | Perform one controlled failed logon for a test account | 4625 | Rule 100120 matches |
| WAZUH-VAL-09 | Generate an approved privileged logon in the lab | 4672 where applicable | Rule 100130 matches |

Do not interpret a missing alert as proof that the event did not occur. Check Windows audit policy, event channel collection, agent status, event forwarding, decoder field names, rule loading, and manager logs.

## Completion record

| Field | Value |
|---|---|
| Test ID |  |
| Host / environment |  |
| Date and time (UTC) |  |
| Operator |  |
| Change approval reference |  |
| Expected result |  |
| Actual result |  |
| Pass / Fail / Blocked |  |
| Evidence location |  |
| Notes and follow-up |  |
