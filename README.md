# Entra ID Security Assessment Platform

Modular, content-pack-driven assessment for Microsoft Entra ID (Azure AD). The
baseline lives entirely in JSON, the collector hits Microsoft Graph, the engine
evaluates rules against a normalized snapshot, and the renderer binds findings to
an HTML template — no rule logic in scripts, no inline HTML in code.

```
.
├── baseline/
│   ├── rule-pack-schema.json         JSON-Schema describing the predicate grammar
│   └── rules/
│       ├── ca-rules.json             Conditional Access (CA-XXX)
│       ├── identity-protection-rules.json (IDP-XXX)
│       ├── auth-rules.json           Authentication methods / strengths (AUTH-XXX)
│       └── workload-identity-rules.json   Service principals / apps (WI-XXX)
├── collector/
│   └── Collect-TenantData.ps1        Graph collector → output/tenant-data.json (also the file shipped to customers)
├── schema/
│   └── normalized-schema.json        Canonical tenant snapshot shape
├── engine/
│   └── evaluator.ps1                 Predicate evaluator → output/findings.json
├── reporting/
│   ├── template.html                 Mustache-style HTML template
│   └── renderer.ps1                  Bind findings.json → output/report.html
├── samples/
│   └── sample-tenant-data.json       Synthetic snapshot for offline demos
├── output/                           Generated artifacts (per tenant)
└── run-assessment.ps1                End-to-end orchestrator
```

## Requirements

* PowerShell 7+
* Microsoft Graph PowerShell SDK (for live collection)

  ```powershell
  Install-Module Microsoft.Graph -Scope CurrentUser
  ```

* Delegated read-only Graph scopes (requested by the collector):

  * `Policy.Read.All`
  * `Policy.Read.ConditionalAccess`
  * `IdentityRiskyUser.Read.All`
  * `Directory.Read.All`
  * `Application.Read.All`
  * `RoleManagement.Read.Directory`
  * `AuditLog.Read.All`
  * `UserAuthenticationMethod.Read.All` *(only when `-BreakGlassAccounts` is used)*

## Quick start

### Live tenant

```powershell
# Interactive auth
./run-assessment.ps1

# Non-default tenant + device code
./run-assessment.ps1 -TenantId <guid> -UseDeviceCode

# Validate break-glass / emergency access accounts (recommended)
./run-assessment.ps1 -BreakGlassAccounts 'bg1@contoso.onmicrosoft.com','bg2@contoso.onmicrosoft.com'

# Explicitly skip break-glass validation (records the decision in the report)
./run-assessment.ps1 -SkipBreakGlassValidation
```

### Break-glass account validation

Emergency access accounts are tenant-specific and cannot be auto-discovered, so they must be passed in explicitly.
When supplied, each account is scored against the
[Microsoft Entra emergency access checklist](https://learn.microsoft.com/entra/identity/role-based-access-control/security-emergency-access):

* Cloud-only (created on the initial `*.onmicrosoft.com` domain, not synced or federated)
* Phishing-resistant credential registered (FIDO2 / CBA / Windows Hello for Business)
* Permanent active Global Administrator (not PIM-eligible)
* Excluded from every enabled Conditional Access policy that enforces MFA
* Exercised within the last 90 days

If `-BreakGlassAccounts` is omitted **and** `-SkipBreakGlassValidation` is not set, the report shows a
`Not Provided` banner. If `-SkipBreakGlassValidation` is set, the report shows a `Skipped` banner and a
single informational finding `ADMIN-009` is raised so the decision is auditable.

### Offline demo (no Graph calls)

```powershell
./run-assessment.ps1 -UseSampleData
```

### Customer-driven collection

When you cannot connect to the customer tenant yourself, send them
[collector/Collect-TenantData.ps1](collector/Collect-TenantData.ps1) — it is
self-contained (no engine, no rules, no template, no helper files). They run
it; they return `tenant-data.json`; you evaluate.

```powershell
# 1. Send collector/Collect-TenantData.ps1 to the customer.
#    They run:
#       .\Collect-TenantData.ps1
#    which produces .\snapshot\tenant-data.json for them to return to you.

# 2. Drop the returned file into ./output as tenant-data.json and run the
#    evaluator + renderer:
./run-assessment.ps1 -SkipCollect

#    — or point at the file directly without copying:
./run-assessment.ps1 -SnapshotPath 'C:\path\to\customer-tenant-data.json'
```

`-SnapshotPath` copies the snapshot into the output directory and runs the
evaluator + renderer. Any break-glass switches on this command are ignored
because the snapshot already carries the customer's `breakGlassConfig`
decision.

The customer-facing script contains its own `Get-Help` documentation
(prerequisites, required Graph scopes, what is/isn't collected,
troubleshooting). The customer can run
`Get-Help .\Collect-TenantData.ps1 -Full` for the full reference.

Outputs (in `output/`):

| File                | Purpose                                       |
|---------------------|-----------------------------------------------|
| `tenant-data.json`  | Normalized snapshot (matches `schema/normalized-schema.json`) |
| `tenant-data-raw.json` | Raw per-endpoint Graph responses (audit / replay) |
| `findings.json`     | Structured findings with affected resources   |
| `report.html`       | Self-contained styled HTML report             |

## Architecture

```
┌────────────────────┐    ┌──────────────────┐    ┌──────────────────┐
│ collector/export   │ →  │ tenant-data.json │ →  │ engine/evaluator │
└────────────────────┘    └──────────────────┘    └────────┬─────────┘
                                                           ↓
                                                  ┌──────────────────┐
                                                  │  findings.json   │
                                                  └────────┬─────────┘
                                                           ↓
                          ┌──────────────────┐    ┌──────────────────┐
                          │ baseline/rules   │ ←→ │ reporting/renderer │
                          └──────────────────┘    └────────┬─────────┘
                                                           ↓
                                                  ┌──────────────────┐
                                                  │   report.html    │
                                                  └──────────────────┘
```

### Strict separation of concerns

| Concern         | Lives in                          | What it must NOT do                          |
|-----------------|-----------------------------------|----------------------------------------------|
| Baseline        | `baseline/rules/*.json`           | Contain PowerShell expressions               |
| Collection      | `collector/export.ps1`            | Implement any rule logic                     |
| Evaluation      | `engine/evaluator.ps1`            | Hardcode rule-specific behaviour             |
| Reporting       | `reporting/template.html` + `renderer.ps1` | Build HTML inline in scripts          |

## Rule grammar

Each rule is one JSON object inside a category pack:

```jsonc
{
  "ruleId":       "WI-001",         // pattern: (CA|IDP|AUTH|WI)-NNN
  "category":     "WorkloadIdentity",
  "title":        "...",
  "description":  "...",
  "severity":     "Critical|High|Medium|Low|Info",
  "references":   ["https://..."],
  "logic": {
    "target":            "servicePrincipals",   // top-level collection in the snapshot, or "tenant"
    "match":             { /* predicate */ },
    "evidenceTemplate":  "Service principal '{displayName}' has ...",
    "resourceIdField":   "id",
    "resourceNameField": "displayName"
  },
  "recommendation": "..."
}
```

### Predicate grammar

The `match` block is a recursive predicate. The full grammar is in
[`baseline/rule-pack-schema.json`](baseline/rule-pack-schema.json):

* **Combinators** — `{ "and": [ ... ] }`, `{ "or": [ ... ] }`, `{ "not": { ... } }`
* **Quantifiers** — `{ "path": "arr", "any": <pred> }`, `... "all": <pred>`, `... "none": <pred>`
* **Leaves** — `{ "path": "<dot.path>", "op": "<operator>", "value": <literal> }`

Operators: `equals` `notEquals` `in` `notIn` `contains` `notContains` `exists`
`notExists` `nonEmpty` `isEmpty` `gt` `gte` `lt` `lte` `countGt` `countGte`
`countLt` `countLte` `countEquals` `matches` `daysUntilLte` `daysUntilGte`
`daysSinceLte` `daysSinceGte`.

### Adding a new rule

1. Pick the right category file under `baseline/rules/`.
2. Append a rule with the next sequential `ruleId` (e.g. `WI-009`).
3. Re-run `./run-assessment.ps1 -SkipCollect`. No code changes required.

## Detection coverage (current pack)

The Users & Risk passkey registration coverage finding (USR-005) has been removed
pending validation of the collection signal. Passkey registration data is still
collected; the separate FIDO2 / passkeys enablement check (AUTH-003) is unchanged.

### Credential assessment

Credential rules now assess **both application registrations and service principals**.
Dates are recalculated from captured start/expiry timestamps as of
`metadata.collectedAt`; stale derived flags are not trusted. Missing numeric values
do not compare as zero. Missing/invalid dates and unknown purpose are reported by
WI-009 and in the report's credential coverage table, not as confirmed expiry risks.
A passing expiry check means no issue was found in the assessable subset.
Expiry checks use a captured expiry independently of a missing or inverted start
date; inverted dates remain a WI-009 conflict requiring source verification.
Conflicting expiry values for the same credential remain unknown.
Lifetime checks require consistent start/expiry dates and use calendar months,
not fixed 365/730-day approximations. Exact one- and two-year lifetimes are not
flagged merely because they include a leap day.

Token-signing certificates (including SAML) are separate from client authentication.
Graph represents signing material with Sign/Verify keys and a PFX password; the
password shares its key ID with the private key and is not a separate client secret.
The evaluator correlates signing components using key IDs and `customKeyIdentifier`.
It recognizes legacy key/password pairs and the Microsoft federated SSO certificate
name, but does not infer a customer certificate's purpose from its subject or an
App Proxy tag alone. Unclassified legacy certificates remain a coverage gap.
Multi-year signing lifetimes are not client-secret policy violations, and attached
expired signing certificates do not establish active use or an outage.

WI-005 retains the pack's Critical rating **only for active client credentials with
a captured lifetime over 24 calendar months**; it no longer claims missing dates mean no expiry.
Customer-issued signing certificates are not labelled Microsoft-managed.
Recollection is required where the original snapshot lacks dates or key metadata;
offline evaluation leaves that source snapshot unchanged.

See Microsoft's [token-signing certificate representation](https://learn.microsoft.com/graph/api/serviceprincipal-addtokensigningcertificate?view=graph-rest-1.0).

Run focused offline credential regression checks with
`.\tests\credential-assessment.tests.ps1` (no Graph connection or extra test modules).

| Code | Severity | Detection |
|------|----------|-----------|
| CA-001 | Critical | MFA not required for all users |
| CA-002 | Critical | Legacy auth not blocked |
| CA-003 | Critical | Admins not protected by MFA / authentication strength |
| CA-004 | Medium | Policies stuck in report-only state |
| CA-005 | Low      | Disabled policies |
| CA-006 | Medium | >2 user exclusions on enforced policies |
| CA-007 | Medium | No sign-in frequency session controls |
| IDP-001 | High | User-risk policy not enforced |
| IDP-002 | High | Sign-in risk policy not enforced |
| IDP-003 | Medium | Risk policy only covers 'high' |
| AUTH-001 | High | SMS method enabled |
| AUTH-002 | High | Voice method enabled |
| AUTH-003 | Medium | FIDO2 / passkeys not enabled |
| AUTH-004 | Medium | No phishing-resistant authentication strength |
| WI-001 | High | SP has high-privilege Graph app permissions |
| WI-002 | High | SP holds privileged directory role |
| WI-003 | Medium | Known-expired client credentials |
| WI-004 | High | Client credential lifetime >12 calendar months |
| WI-005 | Critical | Client credential lifetime >24 calendar months (consistent dates only) |
| WI-006 | Medium | Multi-tenant application |
| WI-007 | Low | Client credentials with known expiry within 30 days |
| WI-008 | Medium | Service principal owned by foreign tenant |
| WI-009 | Medium | Incomplete credential dates or purpose (assessment gap) |
| WI-010 | Medium | Attached expired token-signing certificates (including SAML) |
| WI-011 | Medium | Token-signing certificates with known expiry within 30 days |

## References

* Conditional Access design — Microsoft Learn ([Plan a Conditional Access deployment](https://learn.microsoft.com/entra/identity/conditional-access/plan-conditional-access))
* Identity Protection risk policies ([Configure risk policies](https://learn.microsoft.com/entra/id-protection/howto-identity-protection-configure-risk-policies))
* Phishing-resistant authentication strength ([Conditional Access authentication strength](https://learn.microsoft.com/entra/identity/authentication/concept-authentication-strengths))
* Zero Trust principles — verify explicitly, least privilege, assume breach
