# PSDcomTriage

[![PowerShell Gallery Version](https://img.shields.io/powershellgallery/v/PSDcomTriage)](https://www.powershellgallery.com/packages/PSDcomTriage)
[![PowerShell Gallery Downloads](https://img.shields.io/powershellgallery/dt/PSDcomTriage)](https://www.powershellgallery.com/packages/PSDcomTriage)

A PowerShell module to group, enrich, and triage **Microsoft-Windows-DistributedCOM Event ID 10016**, generate Event Viewer XML `<Suppress>` filters for benign OS noise, and, where a third-party application is genuinely blocked, repair its application-specific DCOM permission with a backup.

## Why this exists

Event ID 10016 is noisy enough that many teams suppress the entire Event ID in their SIEM or Event Viewer. Blanket suppression hides the few 10016 events that actually matter:

* **Remote DCOM activation attempts** and lateral-movement vehicles ([MITRE T1021.003](https://attack.mitre.org/techniques/T1021/003/))
* **Per-user COM hijacking** in loaded user hives ([MITRE T1546.015](https://attack.mitre.org/techniques/T1546/015/))
* **Unquoted server binary paths** with spaces
* **Broken third-party applications** or **orphaned callers** referencing uninstalled components

`PSDcomTriage` reads the local System log, deduplicates 10016 events into distinct cases, enriches each case with local registry/ACL/binary metadata, and classifies them so you can suppress *only* verified `WindowsByDesign` events ([KB4022522](https://learn.microsoft.com/en-us/troubleshoot/windows-client/application-management/event-10016-logged-when-accessing-dcom)). The report and filter cmdlets are read-only; only `Repair-Dcom10016Permission` and `Restore-Dcom10016Permission` change anything, and only after confirmation.

## Features

* **COM, WinRT & Packaged COM Resolution:** Checks 64/32-bit `CLSID` and `AppID`, `PackagedCom` (MSIX/AppX), and `WindowsRuntime\ActivatableClassId` / `Server` keys.
* **Server Binary & Trust:** Resolves `LocalService` (`ServiceDll` behind `svchost.exe`), `LocalServer32`, `DllSurrogate`, and `InprocServer32`, plus Authenticode signatures and `TrustedInstaller` ownership.
* **Live COM ACL Decoding:** Decodes `LaunchPermission` / `AccessPermission` (or `Ole\Default*Permission`) descriptors into COM rights and flags stale cases (`AlreadyRemediated`).
* **Per-User Hive & AppContainer Lookup:** Checks loaded user hives (`HKU\<SID>_Classes\CLSID`) for per-user overrides and resolves AppContainer SIDs.
* **Event Viewer XML Filter Generator:** Pipes `Suppress` cases directly into a ready-to-paste Event Viewer Custom View XML query.
* **Permission Repair with Rollback:** Plans, applies and restores the single local right a `ThirdPartyDenied` case lacks, with `-WhatIf`/`-Confirm`, a rollback record, read-back verification and conflict detection. `WindowsByDesign` cases are always refused.

## Requirements & Installation

Requires Windows PowerShell 5.1 or PowerShell 7+ on Windows. Run **elevated (Administrator)** to read protected registry ACLs and other users' loaded hives.

```powershell
Install-Module -Name PSDcomTriage
Import-Module -Name PSDcomTriage
```

## Usage

By default, `Get-Dcom10016Report` prints a compact table with `Severity`, `Classification`, `RemediationType`, `Count`, `Account` and `DisplayName`. `Format-List` adds the source address, last occurrence, rationale and remediation. Every enrichment property (registration, server image, signer, ACL and hive checks) remains on the object, so you can expand it when needed:

```powershell
Get-Dcom10016Report                    # compact table
Get-Dcom10016Report | Format-List      # verdict with rationale and remediation
Get-Dcom10016Report | Format-List *    # every property
Get-Dcom10016Report | Select-Object *  # every property, for export or further filtering
```

### 1. Find the cases that generate the most events

`Count` is the number of 10016 events behind each case, so sorting on it shows where the noise comes from:

```powershell
Get-Dcom10016Report |
    Sort-Object Count -Descending |
    Select-Object -First 10
```

### 2. Show only cases that require attention (exclude `WindowsByDesign` noise)

```powershell
Get-Dcom10016Report -Days 30 |
    Where-Object RemediationType -ne 'Suppress' |
    Format-List
```

*(Add `-CollapseUsers` on multi-user/RDS hosts to merge standard user accounts into one case per component.)*

### 3. Create a "Filtered DCOM 10016 Events" Custom View in Event Viewer

```powershell
Get-Dcom10016Report |
    Where-Object RemediationType -eq 'Suppress' |
    New-Dcom10016Filter |
    Set-Clipboard
```

In **Event Viewer** (`eventvwr.msc`) -> **Custom Views** -> **Create Custom View...** -> **XML** tab -> **Edit query manually**, paste:

```xml
<QueryList>
  <Query Id="0" Path="System">
    <Select Path="System">
      *[System[Provider[@Name='Microsoft-Windows-DistributedCOM'] and (EventID=10016)]]
    </Select>
    <Suppress Path="System">
      *[System[Provider[@Name='Microsoft-Windows-DistributedCOM'] and (EventID=10016)]]
      and
      *[EventData[
        (Data[@Name='param2']='Local')
        and
        (
          (Data[@Name='param11']='Unavailable' and (
            (Data[@Name='param4']='{8BC3F05E-D86B-11D0-A075-00C04FB68820}' and Data[@Name='param5']='{8BC3F05E-D86B-11D0-A075-00C04FB68820}' and Data[@Name='param8']='S-1-5-21-0000000000-00000000-0000000000-1001')
            or
            (Data[@Name='param4']='Windows.SecurityCenter.WscBrokerManager' and Data[@Name='param5']='Unavailable' and Data[@Name='param8']='S-1-5-18')
          ))
        )
      ]]
    </Suppress>
  </Query>
</QueryList>
```

### 4. Repair a third-party application's permission

Use repair only after confirming a functional fault. `WindowsByDesign` cases are always excluded; suppress them instead, as recommended by [KB4022522](https://learn.microsoft.com/en-us/troubleshoot/windows-client/application-management/event-10016-logged-when-accessing-dcom).

```powershell
# Plan (read-only): eligible, ineligible and already-granted cases
$plans = Get-Dcom10016Report | New-Dcom10016RepairPlan
$plans | Where-Object Eligible | Format-List

# Preview, then apply selected plans with confirmation (run elevated)
$plans | Where-Object Eligible | Repair-Dcom10016Permission -WhatIf
$results = $plans | Where-Object Eligible | Repair-Dcom10016Permission -Confirm -PassThru

# Undo
$results | Where-Object Status -eq 'Applied' | Restore-Dcom10016Permission -Confirm
```

**Eligibility:** Repair supports `ThirdPartyDenied` cases and, with `-IncludeVendorReview`, `MicrosoftProduct` cases. The planner re-assesses the registration and checks event evidence, requester SID, the denied local right, ACL and machine-wide restrictions. Remote requests, WinRT, packaged COM, AppContainers, conflicting deny entries and protected keys requiring ownership changes are outside its scope.

**Changes:** Repair modifies only the application's AppID permission value. If absent, it uses the corresponding explicitly configured machine default as its baseline; without that baseline, repair refuses the case. Machine-wide defaults, restrictions, unrelated ACEs, registry ownership and event logs are not modified.

| Denied right | AppID value |
| --- | --- |
| Local Launch or Activation | `LaunchPermission` |
| Local Access | `AccessPermission` |

**Backup and rollback:** Before writing, repair checks the planned descriptor hash and saves the original value in a JSON rollback record under `%ProgramData%\PSDcomTriage\Backups` (or `-BackupPath`). Use a directory restricted to Administrators and SYSTEM. Repair verifies the written descriptor and attempts rollback if verification fails. Restore checks the backup's host, target and hashes, and refuses a conflicting current value.

**Results:** With `-PassThru`, repair returns structured results including `Planned`, `Ineligible`, `AlreadyGranted`, `Applied`, `Conflict` and failure or rollback statuses. `Applied` means the configuration was written and verified, not that the application fault is resolved. Exercise the affected workflow again and check for new events; application-managed security may still deny access.

## Why Not Use Microsoft's Static KB4022522 XML Query?

Microsoft's [KB4022522](https://learn.microsoft.com/en-us/troubleshoot/windows-client/application-management/event-10016-logged-when-accessing-dcom) provides a static `<Suppress>` snippet using `Data[@Name='param4'] and Data='{GUID}'`. `New-Dcom10016Filter` builds a dynamic filter instead for four reasons:

| KB4022522 Static Query Limitation | How `New-Dcom10016Filter` Solves It |
| --- | --- |
| **XPath predicate limit (~32):** `Data[@Name='param4'] and Data='{GUID}'` uses 6 predicates per case, failing after ~5 clauses. | Uses `Data[@Name='param4']='{GUID}'` (3 predicates per case), fitting twice as many rules per view. |
| **Loose node binding:** Only checks that `param4` exists and *some* `<Data>` node equals `{GUID}`. | Binds the attribute name and value to the exact same `<Data>` element. |
| **Static & outdated list:** Covers 4 hardcoded CLSIDs; misses WinRT classes (`param5='Unavailable'`) and user SIDs. | Dynamically suppresses only verified `TrustedInstaller`/OS components firing on that host. |
| **Missing `param8` pinning:** Some clauses omit `param8`, muting that CLSID for *all* callers. | Always pins `param8` to the specific SID(s), so unexpected callers still surface. |

## Classifications

| Classification | Severity | Action | Meaning |
| --- | --- | --- | --- |
| `RemoteActivation` | `High` | `Investigate` | Non-local source address or `Remote` locality (potential T1021.003). |
| `PerUserComOverride` | `High` | `Investigate` | User hive (`HKU\<SID>_Classes`) shadows a machine CLSID (potential T1546.015). |
| `UnquotedServerPath` | `Medium` | `CorrectRegistration` | `LocalServer32` or service `ImagePath` is unquoted and contains spaces. |
| `LateralMovementClass` | `Medium` | `Investigate` | Local activation of a known lateral-movement CLSID by a user account. |
| `RegistrationIntegrity` | `Medium` | `Investigate` | `TrustedInstaller`-owned key points to a non-Microsoft binary. |
| `ThirdPartyDenied` | `Medium` | `GrantRight` | Non-Microsoft binary denied access; outputs `reg export` and `dcomcnfg` steps. |
| `PerUserRegistration` | `Low` | `VendorReview` | Registered only in the user's hive (e.g., OneDrive, Teams). |
| `UnregisteredComponent` | `Low` | `RemoveCaller` | Orphaned caller referencing an uninstalled CLSID/AppID. |
| `MicrosoftProduct` | `Low` | `VendorReview` | Microsoft-signed component outside `%SystemRoot%`. |
| `WindowsByDesign` | `Info` | `Suppress` | Built-in OS component; safe to suppress per KB4022522. |
| `AlreadyRemediated` | `Info` | `None` | Current ACL already grants the right; events predate a fix. |

## Running Tests & License

```powershell
Invoke-Pester -Path .\src -Output Detailed
```

Licensed under the [MIT License](./LICENSE).
