<p align="center">
  <img src="project-overview.png"
       alt="Windows IAM and Security Hardening Project Overview"
       width="100%">
</p>

# Windows IAM Hardening and Monitoring

A practical, read-only assessment toolkit for reviewing Windows identity and access controls, selected Windows security settings, and Wazuh event collection.

The repository is designed for an authorized internal assessment. It does not make changes to accounts, group membership, firewall policy, SMB settings, services, registry settings, or audit policy. Review findings with the system owner and obtain approval before remediation.

## Scope

The toolkit covers:

- Windows host and domain/workgroup discovery.
- Local account and local group membership inventory.
- Selected Active Directory or local privileged group membership review.
- Windows Defender Firewall configuration and enabled inbound allow-rule inventory.
- SMB server/client configuration and share permission inventory.
- A starter Wazuh ruleset for selected Windows identity events.
- Validation scenarios and report templates.

It does not claim to be a complete security audit, a vulnerability scanner, or a compliance certification tool.

## Repository layout

```text
windows-iam-hardening-monitoring/
├── README.md
├── .gitignore
├── discovery/
│   ├── domain-discovery.ps1
│   └── local-account-audit.ps1
├── iam/
│   ├── privileged-access-audit.ps1
│   └── access-review-template.csv
├── hardening/
│   ├── firewall-audit.ps1
│   ├── smb-audit.ps1
│   └── baseline-assessment.md
├── wazuh/
│   └── detection-rules/
│       ├── README.md
│       └── local_rules.xml
├── validation/
│   └── test-cases.md
└── reports/
    ├── sample-iam-report.md
    └── sample-hardening-report.md
```

## Safety and authorization

Before running the scripts:

1. Obtain written authorization and define the exact hosts, domains, subnets, and time window in scope.
2. Run discovery and audit scripts from an approved administrative workstation or on the target host as appropriate.
3. Use a read-only account with the minimum permissions needed. Some inventory fields may be unavailable without elevated or delegated permissions.
4. Do not run this toolkit against systems that you do not own or administer.
5. Do not make production changes based only on a script result. Validate the finding, confirm business dependencies, obtain approval, plan rollback, and retest.
6. Treat generated output as confidential. It can contain usernames, group names, hostnames, IP addresses, share paths, and security configuration details.
7. Never commit raw company output, event logs, screenshots containing company data, credentials, tokens, private keys, or Wazuh agent keys to a public repository.

All scripts in this repository are intended to be read-only. They create report files in the output directory, but do not alter the assessed configuration.

## Requirements

- Windows PowerShell 5.1 or PowerShell 7 on Windows.
- Run on a 64-bit PowerShell process for compatibility with Windows local-account cmdlets.
- Windows built-in networking and SMB cmdlets for the firewall and SMB audits.
- ActiveDirectory PowerShell module for Active Directory queries. This module is generally available through RSAT or on an appropriately configured domain controller.
- Sufficient read permissions for the data being queried.

The scripts use built-in Windows cmdlets where possible. They were authored for Windows PowerShell compatibility but must be tested in a lab matching the target Windows Server version before organizational use.

## Quick start

Open an elevated PowerShell session only when needed for complete inventory. Set an output location outside the repository so that sensitive assessment data is not accidentally committed.

```powershell
$Out = Join-Path $env:USERPROFILE 'Documents\IAM-Hardening-Reports'
New-Item -ItemType Directory -Path $Out -Force | Out-Null

# Identify host and domain/workgroup context
.\discovery\domain-discovery.ps1 -OutputDirectory $Out

# Inventory local accounts and local groups
.\discovery\local-account-audit.ps1 -OutputDirectory $Out

# Review privileged groups. Auto mode uses AD if the host is domain-joined
# and the ActiveDirectory module is available. Otherwise it audits local groups.
.\iam\privileged-access-audit.ps1 -OutputDirectory $Out

# Audit Windows Defender Firewall configuration
.\hardening\firewall-audit.ps1 -OutputDirectory $Out

# Audit SMB configuration, shares, and share permissions
.\hardening\smb-audit.ps1 -OutputDirectory $Out
```

To force a specific privileged access audit mode:

```powershell
# Active Directory mode
.\iam\privileged-access-audit.ps1 -Mode ActiveDirectory -OutputDirectory $Out

# Local machine mode
.\iam\privileged-access-audit.ps1 -Mode Local -OutputDirectory $Out
```

In Active Directory mode, provide group names that match the language and naming used in the domain if the defaults do not exist:

```powershell
.\iam\privileged-access-audit.ps1 `
  -Mode ActiveDirectory `
  -ADPrivilegedGroupNames @('Domain Admins','Enterprise Admins','Schema Admins','Administrators','Account Operators','Backup Operators','Server Operators','Group Policy Creator Owners') `
  -OutputDirectory $Out
```

## Output files

Each script writes timestamped CSV and/or JSON reports to the selected output directory. Script-specific output names are printed at completion. The exact files depend on the data available on the host and the permissions of the account running the script.

Do not treat an empty result as proof that a control is secure. It may indicate missing permissions, unsupported cmdlets, an unavailable module, or a scope limitation. Review warnings and errors in the script output.

## Active Directory versus workgroup environments

The toolkit does not assume that Active Directory exists.

- `domain-discovery.ps1` identifies whether the computer is domain-joined and attempts additional read-only AD discovery only when the ActiveDirectory module is available.
- `local-account-audit.ps1` inventories local accounts and local group membership. It does not inventory all domain users.
- `privileged-access-audit.ps1 -Mode Auto` selects Active Directory mode only when the computer is domain-joined and the ActiveDirectory module is available. Otherwise, it audits local privileged groups.
- If auditing a member server, local group membership and domain group membership are separate review areas.

## Wazuh integration

`wazuh/detection-rules/local_rules.xml` is a starter ruleset for Windows identity events. Review `wazuh/detection-rules/README.md` before deploying it. Rule field names must be confirmed against the actual JSON alerts produced by the installed Wazuh version and Windows event collection configuration.

The rules do not configure Windows audit policy, install Sysmon, configure Wazuh agents, or guarantee that events are being collected. Configure and validate those components separately.

## Assessment workflow

1. Define scope and authorization.
2. Run discovery scripts and preserve the output securely.
3. Validate inventory completeness with system owners.
4. Review privileged memberships and account ownership.
5. Review firewall and SMB configuration against the host role and business requirements.
6. Compare applicable settings with a benchmark matching the exact Windows Server version and role.
7. Record each finding with evidence, impact, owner, and proposed treatment.
8. Obtain approval before production changes.
9. Retest after approved changes.
10. Report verified outcomes and unresolved risks separately.

See `hardening/baseline-assessment.md`, `validation/test-cases.md`, and the sample reports for working templates.

## Limitations

- These scripts are inventory and assessment aids, not a substitute for a formal risk assessment.
- A local group inventory does not reveal every effective permission a user may obtain through applications, file ACLs, remote systems, or delegated rights.
- AD nested membership output depends on the AD cmdlet and query permissions. Validate exceptional or cross-forest access paths separately.
- Firewall rule inventory does not establish that a port is reachable from another network. Validate network paths and upstream firewall policy separately.
- SMB share permissions and NTFS permissions are different layers. Review both before drawing conclusions about effective file access.
- A CIS or Microsoft baseline must be selected for the correct Windows version and server role. Do not apply a baseline blindly.
- Wazuh rule examples require event collection and decoder validation. A rule file alone does not prove monitoring is operational.

## Public repository hygiene

Use synthetic sample data only. Keep all organization-specific results outside the repository. The included `.gitignore` excludes common report exports and secret files, but it is not a substitute for reviewing `git status` before every commit.

## License

Choose a license before publishing this repository. Do not imply that your employer endorses or owns the public project unless that has been approved.
