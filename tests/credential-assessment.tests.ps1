$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = Split-Path -Parent $PSScriptRoot

function Assert-Equal {
    param($Actual, $Expected, [string]$Message)
    if (($Actual | ConvertTo-Json -Depth 20 -Compress) -cne ($Expected | ConvertTo-Json -Depth 20 -Compress)) {
        throw "$Message (actual: $($Actual -join ', '); expected: $($Expected -join ', '))"
    }
}

function New-Credential {
    param([string]$Id, [string]$Type = 'secret', $Start, $Expiry, $Usage, $Identifier)
    @{
        keyId = $Id; type = $Type; startDate = $Start; expiryDate = $Expiry
        usage = $Usage; customKeyIdentifier = $Identifier
        displayName = 'CN=customer-issued.example'
        isExpired = $false; daysUntilExpiry = $null; lifetimeDays = $null
    }
}

function New-Owner {
    param([string]$Id, [array]$Credentials)
    @{ id = $Id; appId = "app-$Id"; displayName = $Id; credentials = $Credentials }
}

$tokens = $null
$errors = $null
$collector = [System.Management.Automation.Language.Parser]::ParseFile(
    (Join-Path $root 'collector\Collect-TenantData.ps1'), [ref]$tokens, [ref]$errors)
if ($errors.Count -gt 0) { throw ($errors.Message -join '; ') }
foreach ($name in 'Get-CredentialEnvelope', 'ConvertTo-Iso8601') {
    $definition = $collector.Find({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name
    }, $true)
    . ([scriptblock]::Create($definition.Extent.Text))
}
function Add-Warning {
    param([string]$Message)
    Write-Warning $Message
}

Set-StrictMode -Version 1.0
$unknown = Get-CredentialEnvelope -Entry @{ keyId = 'unknown' } -Type secret
Assert-Equal $unknown.isExpired $null 'Missing expiry must stay unknown in the collector'
$invalid = Get-CredentialEnvelope -Entry @{ keyId = 'invalid'; endDateTime = 'not-a-date' } -Type certificate -WarningVariable dateWarnings
Assert-Equal $invalid.expiryDate $null 'Invalid expiry must remain unknown'
Assert-Equal @($dateWarnings).Count 1 'Invalid credential dates must emit a warning'
$typedDate = Get-CredentialEnvelope -Entry @{
    keyId = 'typed'; startDateTime = [datetimeoffset]'2029-01-01T10:00:00+10:00'
    endDateTime = [datetime]'2030-01-01T00:00:00Z'; usage = 'Sign'; type = 'X509CertAndPassword'
    customKeyIdentifier = 'signing-identifier'
} -Type certificate
Assert-Equal $typedDate.startDate '2029-01-01T00:00:00.0000000Z' 'DateTimeOffset metadata must preserve UTC dates'
Assert-Equal $typedDate.usage 'Sign' 'Collector must retain signing usage'
$inverted = Get-CredentialEnvelope -Entry @{
    keyId = 'inverted'; startDateTime = '2031-01-01T00:00:00Z'; endDateTime = '2020-01-01T00:00:00Z'
} -Type secret -WarningVariable conflictWarnings
Assert-Equal $inverted.lifetimeDays $null 'Inverted dates cannot establish credential lifetime'
Assert-Equal $inverted.isExpired $true 'An inverted start date must not suppress a captured expired timestamp'
Assert-Equal @($conflictWarnings).Count 1 'Inverted dates must emit a collection warning'
Set-StrictMode -Version Latest

$snapshot = @{
    metadata = @{ tenantId = 'test'; tenantDisplayName = 'Credential regression'; collectedAt = '2030-01-01T00:00:00Z' }
    userRegistrationSummary = @{ totalUsers = 10; mfaRegisteredPercent = $null }
    servicePrincipals = @(
        (New-Owner 'missing' @((New-Credential 'missing'))),
        (New-Owner 'legacy-pair' @(
            (New-Credential 'pair' secret),
            (New-Credential 'pair' certificate)
        )),
        (New-Owner 'legacy-unknown' @((New-Credential 'old-cert' certificate '2028-01-01T00:00:00Z' '2032-01-01T00:00:00Z'))),
        (New-Owner 'signing' @(
            (New-Credential 'sign' certificate '2029-01-01T00:00:00Z' '2032-01-01T00:00:00Z' Sign 'thumbprint'),
            (New-Credential 'verify' certificate '2029-01-01T00:00:00Z' '2032-01-01T00:00:00Z' Verify 'thumbprint'),
            (New-Credential 'sign' secret $null $null $null 'thumbprint')
        )),
        (New-Owner 'expired-signing' @(
            (New-Credential 'old-sign' certificate '2027-01-01T00:00:00Z' '2029-12-01T00:00:00Z' Sign)
        )),
        (New-Owner 'soon-signing' @(
            (New-Credential 'soon-sign' certificate '2027-01-01T00:00:00Z' '2030-01-15T00:00:00Z' Sign)
        )),
        (New-Owner 'verify-client' @(
            (New-Credential 'client-cert' certificate '2029-12-01T00:00:00Z' '2030-01-15T00:00:00Z' Verify)
        )),
        @{
            id = 'mixed-saml'; appId = 'mixed'; displayName = 'Mixed SAML'
            preferredSingleSignOnMode = 'saml'
            tags = @('WindowsAzureActiveDirectoryOnPremApp')
            credentials = @(
                (New-Credential 'signing' certificate '2029-01-01T00:00:00Z' '2032-01-01T00:00:00Z' Sign),
                (New-Credential 'independent-secret' secret '2029-12-01T00:00:00Z' '2030-01-31T00:00:00Z')
            )
        }
    )
    applications = @(
        (New-Owner 'app-only-long' @((New-Credential 'long' secret '2029-01-01T00:00:00Z' '2032-01-01T00:00:00Z'))),
        (New-Owner 'app-only-expired' @((New-Credential 'expired' secret '2029-01-01T00:00:00Z' '2029-12-31T23:59:59Z'))),
        (New-Owner 'zero-days' @((New-Credential 'zero' secret '2029-12-01T00:00:00Z' '2030-01-01T00:00:00Z'))),
        (New-Owner 'over-30-days' @((New-Credential 'outside' secret '2029-12-01T00:00:00Z' '2030-01-31T00:00:01Z'))),
        (New-Owner 'app-missing' @((New-Credential 'app-missing'))),
        (New-Owner 'invalid-range' @((New-Credential 'backwards' secret '2031-01-01T00:00:00Z' '2030-01-15T00:00:00Z'))),
        (New-Owner 'expired-invalid-range' @((New-Credential 'expired-backwards' secret '2031-01-01T00:00:00Z' '2029-12-01T00:00:00Z'))),
        @{ id = 'uncollected'; appId = 'uncollected'; displayName = 'Uncollected credentials' }
    )
}

$testDirectory = Join-Path ([System.IO.Path]::GetTempPath()) ('credential-regression-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $testDirectory | Out-Null
$testDirectory = (Resolve-Path -LiteralPath $testDirectory).Path
try {
    $dataPath = Join-Path $testDirectory 'snapshot.json'
    $findingsPath = Join-Path $testDirectory 'findings.json'
    $rulesPath = Join-Path $testDirectory 'rules'
    New-Item -ItemType Directory -Path $rulesPath | Out-Null
    Copy-Item -LiteralPath (Join-Path $root 'baseline\rules\workload-identity-rules.json'), (Join-Path $root 'baseline\rules\users-rules.json') -Destination $rulesPath
    $snapshot | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $dataPath -Encoding utf8
    & (Join-Path $root 'engine\evaluator.ps1') -DataPath $dataPath -RulesDirectory $rulesPath -OutputPath $findingsPath
    $result = Get-Content -LiteralPath $findingsPath -Raw | ConvertFrom-Json
    foreach ($case in @(
        @{ rule = 'WI-003'; ids = @('app-only-expired', 'expired-invalid-range') },
        @{ rule = 'WI-004'; ids = @('app-only-long') },
        @{ rule = 'WI-005'; ids = @('app-only-long') },
        @{ rule = 'WI-007'; ids = @('invalid-range', 'mixed-saml', 'verify-client', 'zero-days') },
        @{ rule = 'WI-009'; ids = @('app-missing', 'expired-invalid-range', 'invalid-range', 'legacy-pair', 'legacy-unknown', 'missing', 'signing', 'uncollected') },
        @{ rule = 'WI-010'; ids = @('expired-signing') },
        @{ rule = 'WI-011'; ids = @('soon-signing') }
    )) {
        $finding = @($result.findings | Where-Object ruleId -eq $case.rule)
        Assert-Equal $finding.Count 1 "Expected finding $($case.rule)"
        Assert-Equal @($finding[0].affectedResources.id | Sort-Object) $case.ids "Wrong affected resources for $($case.rule)"
    }
    $coverage = $result.summary.credentialCoverage | Where-Object source -eq 'Service principal'
    Assert-Equal $coverage.pairedPasswordCount 2 'Signing passwords must not be separate client secrets'
    Assert-Equal $coverage.signingCredentialCount 5 'Sign/Verify components must be correlated without suppressing legacy signing pairs'
    Assert-Equal $coverage.unknownPurposeCount 1 'Legacy certificate purpose must not be guessed from a customer subject'
    Assert-Equal @($result.findings | Where-Object ruleId -eq 'USR-004').Count 0 'Missing numeric metrics must not compare as zero'
    & (Join-Path $root 'reporting\renderer.ps1') -FindingsPath $findingsPath -SnapshotPath $dataPath -OutputPath (Join-Path $testDirectory 'report.html')
    $html = Get-Content -LiteralPath (Join-Path $testDirectory 'report.html') -Raw
    if ($html -notmatch 'Credential assessment coverage' -or $html -notmatch 'Missing expiry' -or $html -notmatch 'WI-009') {
        throw 'HTML must explicitly surface incomplete credential coverage.'
    }
    $calendarSnapshot = @{
        metadata = @{ tenantId = 'test'; tenantDisplayName = 'Calendar regression'; collectedAt = '2028-06-01T00:00:00Z' }
        servicePrincipals = @()
        applications = @(
            (New-Owner 'one-year-exact' @((New-Credential 'one' secret '2027-08-01T00:00:00Z' '2028-08-01T00:00:00Z'))),
            (New-Owner 'one-year-over' @((New-Credential 'one-over' secret '2027-08-01T00:00:00Z' '2028-08-02T00:00:00Z'))),
            (New-Owner 'two-year-exact' @((New-Credential 'two' secret '2027-08-01T00:00:00Z' '2029-08-01T00:00:00Z'))),
            (New-Owner 'two-year-under' @((New-Credential 'two-under' secret '2027-08-01T01:00:00Z' '2029-08-01T00:00:00Z'))),
            (New-Owner 'two-year-over' @((New-Credential 'two-over' secret '2027-08-01T00:00:00Z' '2029-08-01T00:00:01Z'))),
            (New-Owner 'leap-day-one-year' @((New-Credential 'leap-one' secret '2028-02-29T00:00:00Z' '2029-02-28T00:00:00Z'))),
            (New-Owner 'leap-day-two-years' @((New-Credential 'leap-two' secret '2028-02-29T00:00:00Z' '2030-02-28T00:00:00Z')))
        )
    }
    $calendarSnapshot | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $dataPath -Encoding utf8
    & (Join-Path $root 'engine\evaluator.ps1') -DataPath $dataPath -RulesDirectory $rulesPath -OutputPath $findingsPath
    $calendarResult = Get-Content -LiteralPath $findingsPath -Raw | ConvertFrom-Json
    Assert-Equal @(@($calendarResult.findings | Where-Object ruleId -eq 'WI-004')[0].affectedResources.id | Sort-Object) @('leap-day-two-years', 'one-year-over', 'two-year-exact', 'two-year-over', 'two-year-under') 'High lifetime threshold must use calendar months'
    Assert-Equal @(@($calendarResult.findings | Where-Object ruleId -eq 'WI-005')[0].affectedResources.id) @('two-year-over') 'Critical lifetime threshold must exclude exact or shorter two-year terms across leap days'
    Write-Host 'PASS: collector metadata, unknown dates, signing pairs, app-registration scope, conflicting dates, calendar boundaries, and rendered coverage.'
} finally {
    Remove-Item -LiteralPath $testDirectory -Recurse -Force
}
