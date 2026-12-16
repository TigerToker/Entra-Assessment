<#
.SYNOPSIS
    Evaluates normalized tenant data against the JSON baseline rule packs and
    emits findings.json.

.DESCRIPTION
    Pure data-driven evaluator. No rule-specific logic lives in this script -
    each rule's behaviour is fully defined by its JSON 'logic' block.

    Supported predicate grammar (recursive):

        Combinators:
            { "and": [ predicate, ... ] }
            { "or" : [ predicate, ... ] }
            { "not":   predicate }

        Quantifiers (require an array at 'path' relative to current item):
            { "path": "<dotted.path>", "any":  predicate }
            { "path": "<dotted.path>", "all":  predicate }
            { "path": "<dotted.path>", "none": predicate }

        Leaves:
            { "path": "<dotted.path>", "op": "<operator>", "value": <literal> }

        Operators:
            equals, notEquals
            in, notIn                          (value is array)
            contains, notContains              (string contains substring OR array contains element)
            exists, notExists
            nonEmpty, isEmpty                  (array length test)
            gt, gte, lt, lte                   (numeric)
            countGt, countGte, countLt, countLte, countEquals (array length tests)
            matches                            (regex match on string)
            daysUntilLte, daysUntilGte         (date in the future)
            daysSinceLte, daysSinceGte         (date in the past)

    'path' is a dotted-property accessor (e.g. 'conditions.users.includeUsers').

.PARAMETER DataPath
    Path to the normalized snapshot. Default: ../output/tenant-data.json

.PARAMETER RulesDirectory
    Directory containing rule packs. Default: ../baseline/rules

.PARAMETER OutputPath
    Path for findings.json. Default: ../output/findings.json
#>
[CmdletBinding()]
param(
    [string]$DataPath       = (Join-Path $PSScriptRoot '..\output\tenant-data.json'),
    [string]$RulesDirectory = (Join-Path $PSScriptRoot '..\baseline\rules'),
    [string]$OutputPath     = (Join-Path $PSScriptRoot '..\output\findings.json')
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

#region Path access ----------------------------------------------------------

function Get-PathValue {
    <#
        Resolves a dotted path against $item. Returns $null when any segment is
        missing. Hashtables and PSCustomObjects are both supported.
    #>
    param($item, [string]$path)
    if ([string]::IsNullOrEmpty($path)) { return $item }
    $current = $item
    foreach ($segment in ($path -split '\.')) {
        if ($null -eq $current) { return $null }
        if ($current -is [System.Collections.IDictionary]) {
            if ($current.Contains($segment)) { $current = $current[$segment] }
            else { return $null }
        }
        elseif ($current -is [pscustomobject]) {
            $prop = $current.PSObject.Properties[$segment]
            if ($null -ne $prop) { $current = $prop.Value }
            else { return $null }
        }
        else {
            return $null
        }
    }
    return $current
}

function ConvertTo-Array {
    param($value)
    if ($null -eq $value) { return ,@() }
    if ($value -is [string]) { return ,@($value) }
    if ($value -is [System.Collections.IEnumerable]) {
        # ToArray on a generic List avoids the @() argument-binding quirk on List[object]
        if ($value -is [System.Collections.Generic.List[object]]) {
            return ,$value.ToArray()
        }
        return ,@($value)
    }
    return ,@($value)
}

#endregion

#region Operators -----------------------------------------------------------

function Test-Leaf {
    param($item, [hashtable]$Predicate)

    $op = [string]$Predicate.op
    $hasPath  = $Predicate.ContainsKey('path') -and -not [string]::IsNullOrEmpty([string]$Predicate.path)
    $hasValue = $Predicate.ContainsKey('value')

    $actual = if ($hasPath) { Get-PathValue -item $item -path $Predicate.path } else { $item }
    $expected = if ($hasValue) { $Predicate.value } else { $null }

    switch ($op) {
        'equals'    { return ([string]$actual -ceq [string]$expected) -or ($actual -eq $expected) }
        'notEquals' { return -not ((([string]$actual -ceq [string]$expected)) -or ($actual -eq $expected)) }

        'in' {
            $list = ConvertTo-Array $expected
            return $list -contains $actual
        }
        'notIn' {
            $list = ConvertTo-Array $expected
            return -not ($list -contains $actual)
        }

        'contains' {
            if ($actual -is [string]) { return ([string]$actual).IndexOf([string]$expected, [System.StringComparison]::OrdinalIgnoreCase) -ge 0 }
            $arr = ConvertTo-Array $actual
            return $arr -contains $expected
        }
        'notContains' {
            if ($actual -is [string]) { return ([string]$actual).IndexOf([string]$expected, [System.StringComparison]::OrdinalIgnoreCase) -lt 0 }
            $arr = ConvertTo-Array $actual
            return -not ($arr -contains $expected)
        }

        'exists'    { return $null -ne $actual }
        'notExists' { return $null -eq $actual }

        'nonEmpty'  {
            $arr = ConvertTo-Array $actual
            return $arr.Count -gt 0
        }
        'isEmpty'   {
            $arr = ConvertTo-Array $actual
            return $arr.Count -eq 0
        }

        'gt'  { return $null -ne $actual -and $null -ne $expected -and ([double]$actual) -gt  ([double]$expected) }
        'gte' { return $null -ne $actual -and $null -ne $expected -and ([double]$actual) -ge  ([double]$expected) }
        'lt'  { return $null -ne $actual -and $null -ne $expected -and ([double]$actual) -lt  ([double]$expected) }
        'lte' { return $null -ne $actual -and $null -ne $expected -and ([double]$actual) -le  ([double]$expected) }

        'countGt'     { return (ConvertTo-Array $actual).Count -gt  [int]$expected }
        'countGte'    { return (ConvertTo-Array $actual).Count -ge  [int]$expected }
        'countLt'     { return (ConvertTo-Array $actual).Count -lt  [int]$expected }
        'countLte'    { return (ConvertTo-Array $actual).Count -le  [int]$expected }
        'countEquals' { return (ConvertTo-Array $actual).Count -eq  [int]$expected }

        'matches' {
            if ($null -eq $actual) { return $false }
            return [regex]::IsMatch([string]$actual, [string]$expected, 'IgnoreCase')
        }

        'daysUntilLte' {
            if ($null -eq $actual) { return $false }
            try { $dt = [datetime]::Parse([string]$actual) } catch { return $false }
            $days = ($dt.ToUniversalTime() - [datetime]::UtcNow).TotalDays
            return $days -le [double]$expected
        }
        'daysUntilGte' {
            if ($null -eq $actual) { return $false }
            try { $dt = [datetime]::Parse([string]$actual) } catch { return $false }
            $days = ($dt.ToUniversalTime() - [datetime]::UtcNow).TotalDays
            return $days -ge [double]$expected
        }
        'daysSinceLte' {
            if ($null -eq $actual) { return $false }
            try { $dt = [datetime]::Parse([string]$actual) } catch { return $false }
            $days = ([datetime]::UtcNow - $dt.ToUniversalTime()).TotalDays
            return $days -le [double]$expected
        }
        'daysSinceGte' {
            if ($null -eq $actual) { return $false }
            try { $dt = [datetime]::Parse([string]$actual) } catch { return $false }
            $days = ([datetime]::UtcNow - $dt.ToUniversalTime()).TotalDays
            return $days -ge [double]$expected
        }

        default { throw "Unknown operator '$op'." }
    }
}

#endregion

#region Predicate dispatcher ------------------------------------------------

function Test-Predicate {
    param($item, [hashtable]$Predicate)

    if ($Predicate.ContainsKey('and')) {
        foreach ($p in @($Predicate.and)) {
            if (-not (Test-Predicate -item $item -Predicate $p)) { return $false }
        }
        return $true
    }
    if ($Predicate.ContainsKey('or')) {
        foreach ($p in @($Predicate.or)) {
            if (Test-Predicate -item $item -Predicate $p) { return $true }
        }
        return $false
    }
    if ($Predicate.ContainsKey('not')) {
        return -not (Test-Predicate -item $item -Predicate ([hashtable]$Predicate.not))
    }

    # Quantifier: path + any/all/none
    foreach ($q in 'any','all','none') {
        if ($Predicate.ContainsKey($q)) {
            $arr = if ($Predicate.ContainsKey('path') -and -not [string]::IsNullOrEmpty([string]$Predicate.path)) {
                ConvertTo-Array (Get-PathValue -item $item -path $Predicate.path)
            } else {
                ConvertTo-Array $item
            }
            $child = [hashtable]$Predicate[$q]
            $matchCount = 0
            foreach ($el in $arr) {
                if (Test-Predicate -item $el -Predicate $child) { $matchCount++ }
            }
            switch ($q) {
                'any'  { return $matchCount -gt 0 }
                'all'  { return ($matchCount -eq $arr.Count) -and ($arr.Count -gt 0) }
                'none' { return $matchCount -eq 0 }
            }
        }
    }

    # Leaf
    return Test-Leaf -item $item -Predicate $Predicate
}

#endregion

#region JSON normalization --------------------------------------------------

function ConvertTo-Hashtable {
    <#
        Deeply converts PSCustomObject / Hashtable / arrays so that ContainsKey()
        works uniformly. ConvertFrom-Json -AsHashtable does this in PS7+ but we
        recurse manually to support Windows PowerShell 5.1 as well.
    #>
    param($obj)
    if ($null -eq $obj) { return $null }
    if ($obj -is [string]) { return $obj }
    if ($obj -is [System.Collections.IDictionary]) {
        $ht = @{}
        foreach ($k in $obj.Keys) { $ht[[string]$k] = ConvertTo-Hashtable $obj[$k] }
        return $ht
    }
    if ($obj -is [pscustomobject]) {
        $ht = @{}
        foreach ($p in $obj.PSObject.Properties) { $ht[$p.Name] = ConvertTo-Hashtable $p.Value }
        return $ht
    }
    if ($obj -is [System.Collections.IEnumerable]) {
        $list = New-Object System.Collections.Generic.List[object]
        foreach ($e in $obj) { $list.Add((ConvertTo-Hashtable $e)) | Out-Null }
        return ,$list.ToArray()
    }
    return $obj
}

#endregion

#region Evidence rendering --------------------------------------------------

function Format-Evidence {
    param([string]$Template, $Item, $Tenant)
    if ([string]::IsNullOrEmpty($Template)) { return '' }

    return [regex]::Replace($Template, '\{([^}]+)\}', {
        param($m)
        $path = $m.Groups[1].Value
        # special pseudo-fields
        if ($path -eq 'tenantId')          { return [string]$Tenant.metadata.tenantId }
        if ($path -eq 'tenantDisplayName') { return [string]$Tenant.metadata.tenantDisplayName }
        if ($path -like '*.length') {
            $base = $path.Substring(0, $path.Length - 7)
            $arr = ConvertTo-Array (Get-PathValue -item $Item -path $base)
            return [string]$arr.Count
        }
        $v = Get-PathValue -item $Item -path $path
        # Fall back to the snapshot root so tenant-target rules can reference
        # cross-section paths like {breakGlassConfig.skipReason}.
        if ($null -eq $v -and $null -ne $Tenant -and -not ($Item -is [System.Collections.IDictionary] -and $Item.Contains(($path -split '\.')[0]))) {
            $v = Get-PathValue -item $Tenant -path $path
        }
        if ($null -eq $v) { return '' }
        if ($v -is [System.Collections.IEnumerable] -and -not ($v -is [string])) {
            return ($v -join ', ')
        }
        return [string]$v
    })
}

#endregion

#region Severity ranking ----------------------------------------------------

$script:SeverityRank = @{ 'Critical' = 0; 'High' = 1; 'Medium' = 2; 'Low' = 3; 'Info' = 4 }

#endregion

#region Main ----------------------------------------------------------------

if (-not (Test-Path -LiteralPath $DataPath))       { throw "Snapshot not found: $DataPath" }
if (-not (Test-Path -LiteralPath $RulesDirectory)) { throw "Rules directory not found: $RulesDirectory" }

Write-Host "Loading normalized snapshot from $DataPath" -ForegroundColor Cyan
$snapshotRaw = Get-Content -LiteralPath $DataPath -Raw -Encoding UTF8
$snapshot    = ConvertTo-Hashtable (ConvertFrom-Json $snapshotRaw)
. (Join-Path $PSScriptRoot 'credential-normalization.ps1')
$credentialAssessment = Get-CredentialAssessment -Snapshot $snapshot
$snapshot.credentialAssessments = $credentialAssessment.owners

Write-Host "Loading rule packs from $RulesDirectory" -ForegroundColor Cyan
$rulePackFiles = Get-ChildItem -LiteralPath $RulesDirectory -Filter '*-rules.json' -File
if (-not $rulePackFiles) { throw "No rule packs found in $RulesDirectory" }

$findings = New-Object System.Collections.Generic.List[object]
$ruleSummaries = New-Object System.Collections.Generic.List[object]

foreach ($file in $rulePackFiles) {
    Write-Host " - $($file.Name)"
    $packRaw = Get-Content -LiteralPath $file.FullName -Raw -Encoding UTF8
    $pack    = ConvertTo-Hashtable (ConvertFrom-Json $packRaw)

    foreach ($rule in @($pack.rules)) {
        $logic       = [hashtable]$rule.logic
        $targetName  = [string]$logic.target
        $match       = [hashtable]$logic.match
        $idField     = if ($logic.ContainsKey('resourceIdField'))   { [string]$logic.resourceIdField }   else { 'id' }
        $nameField   = if ($logic.ContainsKey('resourceNameField')) { [string]$logic.resourceNameField } else { 'displayName' }
        $evidenceTpl = if ($logic.ContainsKey('evidenceTemplate'))  { [string]$logic.evidenceTemplate }  else { $rule.description }

        # Optional skip clause: { "skip": { "when": <predicate against snapshot
        # root>, "reason": "<template>" } }. When the predicate matches, the
        # rule is recorded with status='Skipped', no finding is emitted, and
        # the affected-resource scan is bypassed. Used for rules that cannot be
        # meaningfully evaluated because the collection phase did not gather
        # the required data (e.g. break-glass per-account checks when the
        # operator passed -SkipBreakGlassValidation or did not provide a
        # break-glass list).
        $skipReason = ''
        $isSkipped  = $false
        if ($logic.ContainsKey('skip')) {
            $skipClause = [hashtable]$logic.skip
            if ($skipClause.ContainsKey('when')) {
                $skipWhen = [hashtable]$skipClause.when
                if (Test-Predicate -item $snapshot -Predicate $skipWhen) {
                    $isSkipped  = $true
                    $reasonTpl  = if ($skipClause.ContainsKey('reason')) { [string]$skipClause.reason } else { '' }
                    $skipReason = Format-Evidence -Template $reasonTpl -Item $snapshot -Tenant $snapshot
                }
            }
        }

        if ($isSkipped) {
            $summaryEntry = [ordered]@{
                ruleId        = [string]$rule['ruleId']
                category      = [string]$rule['category']
                title         = [string]$rule['title']
                severity      = [string]$rule['severity']
                status        = 'Skipped'
                affectedCount = 0
                skipReason    = $skipReason
            }
            [void]$ruleSummaries.Add($summaryEntry)
            continue
        }

        $affectedResources = New-Object System.Collections.Generic.List[object]

        if ($targetName -eq 'tenant') {
            if (Test-Predicate -item $snapshot -Predicate $match) {
                $affectedResources.Add([ordered]@{
                    id       = [string]$snapshot.metadata.tenantId
                    name     = [string]$snapshot.metadata.tenantDisplayName
                    evidence = Format-Evidence -Template $evidenceTpl -Item $snapshot.metadata -Tenant $snapshot
                }) | Out-Null
            }
        }
        else {
            $collection = $snapshot[$targetName]
            if ($null -eq $collection) {
                Write-Warning "Rule $($rule.ruleId): target collection '$targetName' missing from snapshot."
                continue
            }
            foreach ($el in @($collection)) {
                if (Test-Predicate -item $el -Predicate $match) {
                    $affectedResources.Add([ordered]@{
                        id       = [string](Get-PathValue -item $el -path $idField)
                        name     = [string](Get-PathValue -item $el -path $nameField)
                        evidence = Format-Evidence -Template $evidenceTpl -Item $el -Tenant $snapshot
                    }) | Out-Null
                }
            }
        }

        $status = if ($affectedResources.Count -gt 0) { 'Fail' } else { 'Pass' }
        $summaryEntry = [ordered]@{
            ruleId            = [string]$rule['ruleId']
            category          = [string]$rule['category']
            title             = [string]$rule['title']
            severity          = [string]$rule['severity']
            status            = $status
            affectedCount     = $affectedResources.Count
        }
        [void]$ruleSummaries.Add($summaryEntry)

        if ($affectedResources.Count -gt 0) {
            $evidenceStrings = @($affectedResources | ForEach-Object { $_.evidence })

            $refsRaw = $rule['references']
            $refs = if ($null -eq $refsRaw) { @() }
                    elseif ($refsRaw -is [string]) { ,$refsRaw }
                    else { @($refsRaw) }

            $findingEntry = [ordered]@{
                ruleId            = [string]$rule['ruleId']
                category          = [string]$rule['category']
                title             = [string]$rule['title']
                description       = [string]$rule['description']
                severity          = [string]$rule['severity']
                references        = $refs
                affectedResources = $affectedResources.ToArray()
                evidence          = ($evidenceStrings | Select-Object -First 5) -join ' | '
                recommendation    = [string]$rule['recommendation']
            }
            [void]$findings.Add($findingEntry)
        }
    }
}

# Sort findings: severity asc, then category, then ruleId
$ordered = $findings | Sort-Object `
    @{ Expression = { $script:SeverityRank[$_.severity] } }, `
    'category', 'ruleId'

# Counts
$counts = [ordered]@{}
foreach ($s in 'Critical','High','Medium','Low','Info') {
    $counts[$s] = @($ordered | Where-Object { $_.severity -eq $s }).Count
}

$summary = [ordered]@{
    tenantId          = [string]$snapshot.metadata.tenantId
    tenantDisplayName = [string]$snapshot.metadata.tenantDisplayName
    generatedAt       = (Get-Date).ToUniversalTime().ToString('o')
    rulesEvaluated    = $ruleSummaries.Count
    rulesSkipped      = @($ruleSummaries | Where-Object { $_.status -eq 'Skipped' }).Count
    findingsCount     = $ordered.Count
    bySeverity        = $counts
    ruleResults       = $ruleSummaries.ToArray()
    credentialCoverage = $credentialAssessment.coverage
    credentialAssessedAt = $credentialAssessment.assessedAt
}

$result = [ordered]@{
    summary   = $summary
    findings  = $ordered
}

$outDir = Split-Path -Parent $OutputPath
if (-not (Test-Path -LiteralPath $outDir)) {
    New-Item -ItemType Directory -Path $outDir -Force | Out-Null
}
$result | ConvertTo-Json -Depth 32 | Set-Content -LiteralPath $OutputPath -Encoding UTF8

Write-Host ''
Write-Host "Findings written to: $OutputPath" -ForegroundColor Green
Write-Host ('Rules evaluated   : {0}' -f $summary.rulesEvaluated)
Write-Host ('Rules skipped     : {0}' -f $summary.rulesSkipped)
Write-Host ('Findings          : {0}' -f $summary.findingsCount)
foreach ($s in 'Critical','High','Medium','Low','Info') {
    Write-Host ("  {0,-9}: {1}" -f $s, $counts[$s])
}

#endregion
