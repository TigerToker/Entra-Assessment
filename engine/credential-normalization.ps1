function ConvertTo-CredentialTimestamp {
    param($Value)
    if ($null -eq $Value -or [string]::IsNullOrWhiteSpace([string]$Value)) { return $null }
    if ($Value -is [datetimeoffset]) { return $Value.UtcDateTime }
    if ($Value -is [datetime]) { return $Value.ToUniversalTime() }
    $parsed = [datetimeoffset]::MinValue
    if ([datetimeoffset]::TryParse([string]$Value, [cultureinfo]::InvariantCulture,
            [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$parsed)) {
        return $parsed.UtcDateTime
    }
    Write-Warning 'Invalid credential timestamp; treating it as unknown metadata.'
    return $null
}

function Get-CredentialAssessment {
    param([hashtable]$Snapshot)

    $assessedAt = ConvertTo-CredentialTimestamp $Snapshot.metadata.collectedAt
    if ($null -eq $assessedAt) {
        throw 'Credential assessment requires a valid metadata.collectedAt timestamp.'
    }

    $owners = New-Object System.Collections.Generic.List[object]
    $coverage = New-Object System.Collections.Generic.List[object]
    foreach ($collection in 'servicePrincipals', 'applications') {
        $ownerType = if ($collection -eq 'applications') { 'Application registration' } else { 'Service principal' }
        $totals = [ordered]@{
            source = $ownerType
            collected = $Snapshot.ContainsKey($collection) -and $null -ne $Snapshot[$collection]
            credentialCount = 0
            missingExpiryCount = 0
            missingStartCount = 0
            unknownPurposeCount = 0
            pairedPasswordCount = 0
            clientCredentialCount = 0
            signingCredentialCount = 0
        }
        foreach ($owner in @($Snapshot[$collection])) {
            if ($null -eq $owner) { continue }
            $raw = @($owner['credentials'] | Where-Object { $null -ne $_ })
            $signingIds = @{}
            $signingIdentifiers = @{}
            foreach ($credential in $raw) {
                if ($collection -ne 'servicePrincipals') { continue }
                $hasPasswordPair = $credential['type'] -eq 'certificate' -and $credential['keyId'] -and
                    @($raw | Where-Object { $_['type'] -eq 'secret' -and $_['keyId'] -eq $credential['keyId'] }).Count -gt 0
                if ($credential['usage'] -eq 'Sign' -or $credential['keyType'] -eq 'X509CertAndPassword' -or $hasPasswordPair) {
                    if ($credential['keyId']) { $signingIds[[string]$credential['keyId']] = $true }
                    if ($credential['customKeyIdentifier']) { $signingIdentifiers[[string]$credential['customKeyIdentifier']] = $true }
                }
            }

            $groups = @{}
            $unknownPurposeCount = 0
            $missingExpiryCount = 0
            $missingStartCount = 0
            $pairedPasswordCount = 0
            $entryIndex = 0
            foreach ($credential in $raw) {
                $entryIndex++
                $start = ConvertTo-CredentialTimestamp $credential['startDate']
                $expiry = ConvertTo-CredentialTimestamp $credential['expiryDate']
                if ($null -eq $start) { $missingStartCount++ }
                if ($null -eq $expiry) { $missingExpiryCount++ }
                $purpose = 'unknown'
                $isSigning = ($credential['keyId'] -and $signingIds.ContainsKey([string]$credential['keyId'])) -or
                    ($credential['customKeyIdentifier'] -and $signingIdentifiers.ContainsKey([string]$credential['customKeyIdentifier']))
                if ($collection -eq 'applications') {
                    $purpose = 'clientAuthentication'
                } elseif ($isSigning -or $credential['displayName'] -like 'CN=Microsoft Azure Federated SSO*') {
                    $purpose = 'tokenSigning'
                } elseif ($credential['type'] -eq 'certificate' -and $credential['displayName'] -like 'CN=Microsoft Azure Application Proxy*') {
                    $purpose = 'platform'
                } elseif ($credential['type'] -eq 'secret') {
                    $purpose = 'clientAuthentication'
                } elseif ($credential['usage'] -eq 'Verify' -and $owner['preferredSingleSignOnMode'] -ne 'saml') {
                    $purpose = 'clientAuthentication'
                }
                if ($purpose -eq 'unknown') { $unknownPurposeCount++ }

                # Graph represents a token-signing private key and its PFX password
                # with the same keyId. They are one certificate, not a client secret.
                if ($purpose -eq 'tokenSigning' -and $credential['type'] -eq 'secret' -and
                        $credential['keyId'] -and $signingIds.ContainsKey([string]$credential['keyId'])) {
                    $pairedPasswordCount++
                    continue
                }
                $groupKey = "$purpose|entry-$entryIndex"
                if ($credential['keyId']) { $groupKey = "$purpose|$($credential['keyId'])" }
                if ($purpose -eq 'tokenSigning' -and $credential['customKeyIdentifier']) {
                    $groupKey = "$purpose|$($credential['customKeyIdentifier'])"
                }
                if (-not $groups.ContainsKey($groupKey)) {
                    $groups[$groupKey] = New-Object System.Collections.Generic.List[object]
                }
                $groups[$groupKey].Add(@{ start = $start; expiry = $expiry }) | Out-Null
            }

            $credentials = @(
                foreach ($key in @($groups.Keys | Sort-Object)) {
                    $entries = $groups[$key]
                    $starts = @($entries | ForEach-Object { $_.start } | Where-Object { $null -ne $_ } | Sort-Object -Unique)
                    $expiries = @($entries | ForEach-Object { $_.expiry } | Where-Object { $null -ne $_ } | Sort-Object -Unique)
                    $start = if ($starts.Count -eq 1) { $starts[0] } else { $null }
                    $expiry = if ($expiries.Count -eq 1) { $expiries[0] } else { $null }
                    $datesConsistent = $null -eq $start -or $null -eq $expiry -or $start -le $expiry
                    $lifetimeMonthsCeiling = $null
                    if ($null -ne $start -and $null -ne $expiry -and $datesConsistent) {
                        $lifetimeMonthsCeiling = ($expiry.Year - $start.Year) * 12 + $expiry.Month - $start.Month
                        # Round up only when expiry exceeds the calendar anniversary;
                        # exactly two years remains 24 months even across a leap day.
                        if ($expiry -gt $start.AddMonths($lifetimeMonthsCeiling)) { $lifetimeMonthsCeiling++ }
                    }
                    [ordered]@{
                        purpose = ($key -split '\|', 2)[0]
                        expiryDate = $expiry
                        isExpired = if ($null -ne $expiry) { $expiry -lt $assessedAt } else { $null }
                        daysUntilExpiry = if ($null -ne $expiry) { ($expiry - $assessedAt).TotalDays } else { $null }
                        lifetimeDays = if ($null -ne $start -and $null -ne $expiry -and $datesConsistent) { ($expiry - $start).TotalDays } else { $null }
                        lifetimeMonthsCeiling = $lifetimeMonthsCeiling
                        metadataConflict = -not $datesConsistent -or $starts.Count -gt 1 -or $expiries.Count -gt 1
                    }
                }
            )
            $conflictCount = @($credentials | Where-Object { $_.metadataConflict }).Count
            $clientCount = @($credentials | Where-Object { $_.purpose -eq 'clientAuthentication' }).Count
            $signingCount = @($credentials | Where-Object { $_.purpose -eq 'tokenSigning' }).Count
            $owners.Add([ordered]@{
                id = $owner.id
                appId = $owner.appId
                displayName = $owner.displayName
                ownerType = $ownerType
                credentials = $credentials
                credentialCount = $raw.Count
                missingExpiryCount = $missingExpiryCount
                missingStartCount = $missingStartCount
                unknownPurposeCount = $unknownPurposeCount
                metadataConflictCount = $conflictCount
                credentialsCollected = $owner.ContainsKey('credentials') -and $null -ne $owner['credentials']
            }) | Out-Null
            $totals.credentialCount += $raw.Count
            $totals.missingExpiryCount += $missingExpiryCount
            $totals.missingStartCount += $missingStartCount
            $totals.unknownPurposeCount += $unknownPurposeCount
            $totals.pairedPasswordCount += $pairedPasswordCount
            $totals.clientCredentialCount += $clientCount
            $totals.signingCredentialCount += $signingCount
        }
        $coverage.Add($totals) | Out-Null
    }
    return @{
        owners = $owners.ToArray()
        coverage = $coverage.ToArray()
        assessedAt = $assessedAt.ToString('o')
    }
}
