# Microsoft Sentinel: Entra ID and Windows Detection Pack

A set of five KQL analytics rules for identity and endpoint attacks, each mapped to MITRE ATT&CK, with tuning notes and a validation method.

## Environment
- Microsoft Sentinel workspace on an Azure free or trial subscription
- Microsoft Entra ID sign-in and audit logs connected (SigninLogs, AuditLogs)
- One Windows VM sending Security events through the Azure Monitor Agent and a Data Collection Rule (SecurityEvent table)

## Detections

| # | Detection | Table | MITRE ATT&CK |
|---|-----------|-------|--------------|
| 1 | Password spray from a single IP | SigninLogs | T1110.003 |
| 2 | Successful sign-in after repeated failures | SigninLogs | T1110 |
| 3 | MFA fatigue (repeated MFA failures) | SigninLogs | T1621 |
| 4 | Privileged role assigned | AuditLogs | T1098.003 |
| 5 | Windows brute force by source | SecurityEvent | T1110 |

The queries are below. Each one includes the entity mapping to set in the analytics rule wizard and tuning notes.

## Status
The detection logic and mapping are complete. Testing against a live lab is tracked in the validation log below.

## Validation log

| Detection | Test performed | Result | Date |
|---|---|---|---|
| 1. Password spray | Not yet tested | | |
| 2. Success after failures | Not yet tested | | |
| 3. MFA fatigue | Not yet tested | | |
| 4. Privileged role assigned | Not yet tested | | |
| 5. Windows brute force | Not yet tested | | |

Each row is updated with what was run, what fired, and any threshold changes once tested.

> Check the ResultType codes against your own tenant's logs before relying on them.

---

## Queries

### 1. Password spray from a single IP

```kusto
// Detection: Password spray from a single IP
// MITRE: T1110.003 Password Spraying (Credential Access)
// Table: SigninLogs | Schedule: every 15 min, lookback 1 hour
// ResultType 50126 = invalid username or password
SigninLogs
| where TimeGenerated > ago(1h)
| where ResultType == "50126"
| summarize
    FailedAttempts = count(),
    TargetedUsers = dcount(UserPrincipalName),
    Users = make_set(UserPrincipalName, 20),
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated)
    by IPAddress, bin(TimeGenerated, 15m)
| where TargetedUsers >= 10 and FailedAttempts >= 15
| extend IPCustomEntity = IPAddress
// Entity mapping: IP -> IPAddress
// Tuning: raise thresholds for busy tenants; allowlist known office NAT IPs and
// security scanners; exclude service accounts that routinely fail.
```

### 2. Successful sign-in after repeated failures

```kusto
// Detection: Successful sign-in after repeated failures (possible account compromise)
// MITRE: T1110 Brute Force (Credential Access)
// Table: SigninLogs | Schedule: every 15 min, lookback 1 hour
let failures =
    SigninLogs
    | where TimeGenerated > ago(1h)
    | where ResultType == "50126"
    | summarize Fails = count() by UserPrincipalName, IPAddress;
let successes =
    SigninLogs
    | where TimeGenerated > ago(1h)
    | where ResultType == "0"
    | project SuccessTime = TimeGenerated, UserPrincipalName, IPAddress, AppDisplayName, Location;
failures
| where Fails >= 5
| join kind=inner successes on UserPrincipalName, IPAddress
| project UserPrincipalName, IPAddress, Fails, SuccessTime, AppDisplayName, Location
// Entity mapping: Account -> UserPrincipalName, IP -> IPAddress
// Tuning: increase Fails for users who mistype often; add a condition for a
// sign-in from a country the user has not signed in from before.
```

### 3. MFA fatigue

```kusto
// Detection: MFA fatigue (many MFA denials or failures for one user)
// MITRE: T1621 Multi-Factor Authentication Request Generation (Credential Access)
// Table: SigninLogs | Schedule: every 15 min, lookback 1 hour
// 500121 = authentication failed during strong authentication request
// 50074  = strong authentication required
SigninLogs
| where TimeGenerated > ago(1h)
| where ResultType in ("500121", "50074")
| summarize
    MfaFailures = count(),
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated),
    IPs = make_set(IPAddress, 10)
    by UserPrincipalName
| where MfaFailures >= 5
// Entity mapping: Account -> UserPrincipalName
// Tuning: confirm which codes appear for denied prompts in your tenant.
// A follow-up rule can alert when an MFA success appears right after this pattern.
```

### 4. Privileged role assigned

```kusto
// Detection: Privileged directory role assigned
// MITRE: T1098.003 Account Manipulation: Additional Cloud Roles (Persistence)
// Table: AuditLogs | Schedule: every 15 min, lookback 1 day
AuditLogs
| where TimeGenerated > ago(1d)
| where OperationName in ("Add member to role", "Add eligible member to role")
| mv-expand prop = TargetResources[0].modifiedProperties
| where tostring(prop.displayName) == "Role.DisplayName"
| extend Role = trim('"', tostring(prop.newValue))
| where Role has_any ("Global Administrator", "Privileged Role Administrator", "User Access Administrator")
| extend Actor = tostring(InitiatedBy.user.userPrincipalName),
         Target = tostring(TargetResources[0].userPrincipalName)
| project TimeGenerated, OperationName, Role, Actor, Target
// Entity mapping: Account -> Actor, Account -> Target
// Tuning: allowlist approved admin-change accounts and change windows.
// The JSON layout can differ slightly; check one real event with
// AuditLogs | take 1 and adjust the property names.
```

### 5. Windows brute force by source

```kusto
// Detection: Windows brute force by source address
// MITRE: T1110 Brute Force (Credential Access)
// Table: SecurityEvent | Schedule: every 10 min, lookback 30 min
// 4625 = failed logon
SecurityEvent
| where TimeGenerated > ago(30m)
| where EventID == 4625
| summarize
    Failures = count(),
    Accounts = dcount(TargetAccount),
    TargetedAccounts = make_set(TargetAccount, 10)
    by IpAddress, Computer, bin(TimeGenerated, 10m)
| where Failures >= 10
| extend IPCustomEntity = IpAddress, HostCustomEntity = Computer
// Entity mapping: IP -> IpAddress, Host -> Computer
// Tuning: exclude 127.0.0.1 and "-" values, vulnerability scanners and monitoring hosts.
```
