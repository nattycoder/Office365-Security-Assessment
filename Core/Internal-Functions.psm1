Set-StrictMode -Version Latest

$script:AssessmentFindingSchemaVersion = 2

function Get-PropertyValue {
    [CmdletBinding()]
    param(
        [AllowNull()]$Object,
        [Parameter(Mandatory)][string]$Name
    )

    if ($null -eq $Object) {
        return $null
    }

    if ($Object -is [System.Collections.IDictionary]) {
        foreach ($key in $Object.Keys) {
            if ([string]::Equals([string]$key, $Name, [System.StringComparison]::OrdinalIgnoreCase)) {
                return (Write-Output -NoEnumerate $Object[$key])
            }
        }
    }

    foreach ($property in $Object.PSObject.Properties) {
        if ([string]::Equals([string]$property.Name, $Name, [System.StringComparison]::OrdinalIgnoreCase)) {
            return (Write-Output -NoEnumerate $property.Value)
        }
    }

    return $null
}

function ConvertTo-PropertyObjectArray {
    [CmdletBinding()]
    param(
        [AllowNull()]$InputObject
    )

    if ($null -eq $InputObject) {
        return @()
    }

    return @($InputObject)
}

function ConvertTo-BooleanFlag {
    [CmdletBinding()]
    param(
        [AllowNull()]$Value,
        [AllowNull()]$Default = $null
    )

    $values = @(
        ConvertTo-PropertyObjectArray -InputObject $Value |
            Where-Object { $null -ne $_ }
    )

    if (@($values).Count -eq 0) {
        return $Default
    }

    if (@($values).Count -gt 1) {
        $recognized = @()
        foreach ($entry in @($values)) {
            $normalized = ConvertTo-BooleanFlag -Value $entry -Default $null
            if ($null -ne $normalized) {
                $recognized += [bool]$normalized
            }
        }

        if (@($recognized).Count -eq 0) {
            return $Default
        }

        return (@($recognized | Where-Object { $_ }).Count -gt 0)
    }

    $entry = $values[0]
    if ($entry -is [bool]) {
        return [bool]$entry
    }

    if ($entry -is [byte] -or
        $entry -is [sbyte] -or
        $entry -is [int16] -or
        $entry -is [uint16] -or
        $entry -is [int32] -or
        $entry -is [uint32] -or
        $entry -is [int64] -or
        $entry -is [uint64] -or
        $entry -is [single] -or
        $entry -is [double] -or
        $entry -is [decimal]) {
        return ([double]$entry -ne 0)
    }

    $text = [string]$entry
    if (-not [string]::IsNullOrWhiteSpace($text)) {
        if ($text -match '^(true|1|yes|y|present|enabled)$') {
            return $true
        }

        if ($text -match '^(false|0|no|n|missing|disabled)$') {
            return $false
        }
    }

    try {
        return [System.Convert]::ToBoolean($entry)
    }
    catch {
        return $Default
    }
}

function Get-UniqueTextArray {
    [CmdletBinding()]
    param(
        [AllowNull()]$Items
    )

    @(
        ConvertTo-PropertyObjectArray -InputObject $Items |
            ForEach-Object {
                $text = ''

                if ($null -eq $_) {
                    return
                }

                if ($_ -is [string] -or
                    $_ -is [byte] -or
                    $_ -is [sbyte] -or
                    $_ -is [int16] -or
                    $_ -is [uint16] -or
                    $_ -is [int32] -or
                    $_ -is [uint32] -or
                    $_ -is [int64] -or
                    $_ -is [uint64] -or
                    $_ -is [single] -or
                    $_ -is [double] -or
                    $_ -is [decimal] -or
                    $_ -is [bool]) {
                    $text = [string]$_
                }
                else {
                    foreach ($propertyName in @('Reason', 'Message', 'DisplayName', 'Name', 'Id', 'Value')) {
                        $candidateValue = Get-PropertyValue -Object $_ -Name $propertyName
                        if (-not [string]::IsNullOrWhiteSpace([string]$candidateValue)) {
                            $text = [string]$candidateValue
                            break
                        }
                    }

                    if ([string]::IsNullOrWhiteSpace($text)) {
                        $text = [string]$_
                    }
                }

                if (-not [string]::IsNullOrWhiteSpace($text)) {
                    $text
                }
            } |
            Sort-Object -Unique
    )
}

function Get-EngineDisplayName {
    [CmdletBinding()]
    param(
        [string]$Source = '',
        [string]$Id = ''
    )

    $sourceKey = [string]$Source
    if ([string]::IsNullOrWhiteSpace($sourceKey) -and -not [string]::IsNullOrWhiteSpace($Id)) {
        $sourceKey = ([string]$Id -split '-')[0]
    }

    switch -Regex ($sourceKey) {
        '^Bench$|^BENCH$' { return 'Benchmark' }
        '^CAP$' { return 'Conditional Access' }
        '^Roles$|^ROLE$' { return 'Privileged Roles' }
        '^Apps$|^APP$' { return 'Applications' }
        '^Infra$|^INFRA$' { return 'Infrastructure' }
        '^EXO$' { return 'Exchange Online' }
        '^SPO$' { return 'SharePoint Online' }
        '^Teams$|^TEAMS$' { return 'Teams' }
        '^Defender$|^DEF$' { return 'Defender for Office 365' }
        default {
            if (-not [string]::IsNullOrWhiteSpace($Source)) { return [string]$Source }
            if (-not [string]::IsNullOrWhiteSpace($Id)) { return [string]$Id }
            return 'Unknown engine'
        }
    }
}

function Test-IsEngineErrorFinding {
    [CmdletBinding()]
    param(
        [AllowNull()]$Finding
    )

    if ($null -eq $Finding) {
        return $false
    }

    $status = [string](Get-PropertyValue -Object $Finding -Name 'Status')
    if ($status -ne 'Error') {
        return $false
    }

    $id = [string](Get-PropertyValue -Object $Finding -Name 'Id')
    $title = [string](Get-PropertyValue -Object $Finding -Name 'Title')
    $findingType = [string](Get-PropertyValue -Object $Finding -Name 'FindingType')
    $evidence = Get-PropertyValue -Object $Finding -Name 'Evidence'
    $failureType = [string](Get-PropertyValue -Object $evidence -Name 'FailureType')
    $stage = [string](Get-PropertyValue -Object $evidence -Name 'Stage')
    $coverageFailure = [bool](ConvertTo-BooleanFlag -Value (Get-PropertyValue -Object $evidence -Name 'CoverageFailure') -Default $false)

    if ($id -match '(^|-)ERROR$') { return $true }
    if ($findingType -match 'EngineFailure|ContractValidationFailure') { return $true }
    if ($failureType -match 'EngineFailure|ContractValidationFailure|ChildProcessFailure|ConnectionFailure') { return $true }
    if ($coverageFailure -and $stage -match '(?i)ChildProcess|GraphConnect|WorkloadConnect|EngineExecution|FindingContractValidation') { return $true }
    if ($title -match '(?i)engine failed|engine coverage failure|contract validation failed|child process failed|connection failed|evidence collection unavailable') { return $true }

    return $false
}

function Test-IsAssessmentCoverageGapFinding {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Finding
    )

    if (Test-IsEngineErrorFinding -Finding $Finding) {
        return $true
    }

    $coverageState = [string](Get-PropertyValue -Object $Finding -Name 'CoverageState')
    $evidenceState = [string](Get-PropertyValue -Object $Finding -Name 'EvidenceState')
    $evidenceQuality = [string](Get-PropertyValue -Object $Finding -Name 'EvidenceQuality')
    $scoreEligibility = [string](Get-PropertyValue -Object $Finding -Name 'ScoreEligibility')
    $findingType = [string](Get-PropertyValue -Object $Finding -Name 'FindingType')
    $coverageFailures = @(
        ConvertTo-PropertyObjectArray -InputObject (Get-PropertyValue -Object $Finding -Name 'CoverageFailures') |
            Where-Object { $null -ne $_ }
    )

    if (@($coverageFailures).Count -gt 0) {
        return $true
    }

    if (
        $scoreEligibility -in @('ManualReview', 'Advisory', 'Informational') -or
        $findingType -in @('ManualReview', 'Advisory', 'Informational')
    ) {
        return $false
    }

    if ($coverageState -in @('Incomplete', 'CollectionGap', 'Partial', 'Failed')) {
        return $true
    }

    if ($evidenceState -eq 'Unavailable' -or $evidenceQuality -in @('IncompleteEvidence', 'CollectionGap')) {
        return $true
    }

    return ($scoreEligibility -eq 'CoverageOnly')
}

function Test-IsCoverageBlockingFinding {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Finding
    )

    $explicitCoverageBlocking = Get-PropertyValue -Object $Finding -Name 'CoverageBlocking'
    if ($null -ne $explicitCoverageBlocking) {
        return [bool](ConvertTo-BooleanFlag -Value $explicitCoverageBlocking -Default $false)
    }

    if (-not (Test-IsAssessmentCoverageGapFinding -Finding $Finding)) {
        return $false
    }

    if (Test-IsEngineErrorFinding -Finding $Finding) {
        return $true
    }

    $scoreEligibility = [string](Get-PropertyValue -Object $Finding -Name 'ScoreEligibility')
    if ($scoreEligibility -ne 'CoverageOnly') {
        return $false
    }

    $findingType = [string](Get-PropertyValue -Object $Finding -Name 'FindingType')
    if ($findingType -in @('ManualReview', 'Advisory', 'Informational')) {
        return $false
    }

    if ([bool](ConvertTo-BooleanFlag -Value (Get-PropertyValue -Object $Finding -Name 'ManualReviewRequired') -Default $false)) {
        return $false
    }

    $nonBlockingCoverageFindingIds = @(
        'EXO-002', 'EXO-013', 'EXO-016', 'EXO-017', 'EXO-018', 'EXO-019',
        'SPO-005', 'SPO-010', 'SPO-011', 'SPO-012', 'SPO-013', 'SPO-014', 'SPO-015',
        'TEAMS-002', 'TEAMS-006', 'TEAMS-009', 'TEAMS-011', 'TEAMS-012',
        'DEF-004', 'DEF-005', 'DEF-006', 'DEF-007', 'DEF-008', 'DEF-009', 'DEF-010'
    )
    $findingId = [string](Get-PropertyValue -Object $Finding -Name 'Id')
    if ($nonBlockingCoverageFindingIds -contains $findingId) {
        return $false
    }

    return $true
}

function Test-FindingIdFormat {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Id
    )

    $pattern = '^[A-Z]+(?:-[A-Z]+)*-(?:\d{3}|ERROR)$'
    if ($Id -notmatch $pattern) {
        throw "Finding Id '$Id' is invalid. Expected values like 'CAP-001', 'BENCH-CONSENT-001', or 'ENGINE-ERROR'."
    }
}

function Get-FindingScoreTally {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Findings
    )

    $earned = 0
    $possible = 0

    foreach ($finding in @($Findings)) {
        $scoreEligibility = [string](Get-PropertyValue -Object $finding -Name 'ScoreEligibility')
        if ($scoreEligibility -ne 'Scored') {
            continue
        }

        $weight = 0
        try {
            $weight = [int](Get-PropertyValue -Object $finding -Name 'ScoreWeight')
        }
        catch {
            $weight = 0
        }

        $status = [string](Get-PropertyValue -Object $finding -Name 'Status')
        $scopeExcluded = ConvertTo-BooleanFlag -Value (Get-PropertyValue -Object $finding -Name 'ScopeExcluded') -Default $false

        switch ($status) {
            'Passed' {
                $possible += $weight
                $earned += $weight
            }
            'Review' {
                $possible += $weight
            }
            'Failed' {
                $possible += $weight
            }
            'Error' {
                $possible += $weight
            }
            'NotApplicable' {
                continue
            }
        }
    }

    [pscustomobject]@{
        Earned   = $earned
        Possible = $possible
    }
}

function New-AssessmentFinding {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Id,
        [Parameter(Mandatory)][string]$Title,
        [Parameter(Mandatory)][ValidateSet('Critical', 'High', 'Medium', 'Low', 'Informational')][string]$Severity,
        [Parameter(Mandatory)][ValidateSet('Failed', 'Review', 'Passed', 'NotApplicable', 'Error')][string]$Status,
        [Parameter(Mandatory)][object]$Evidence,
        [Parameter(Mandatory)][string]$WhyItMatters,
        [Parameter(Mandatory)][string]$RemediationKey,
        [ValidateSet('Tenant Hygiene', 'Conditional Access', 'Privileged Access', 'Authentication Methods',
            'Application Governance', 'Data Protection', 'Network Security', 'Device Security',
            'Hybrid Identity', 'Infrastructure', 'Email Security', 'Collaboration Security',
            'Threat Protection', '')]
        [string]$Category = '',
        [string[]]$AffectedObjects,
        [ValidateSet('Bench', 'CAP', 'Roles', 'Apps', 'Infra', 'EXO', 'SPO', 'Teams', 'Defender', '')]
        [string]$Source = '',
        [ValidateSet('Devices', 'Applications', 'Network', 'Infrastructure', 'Data', '')]
        [string]$ZeroTrustPillar = '',
        [ValidateSet('Verify Explicitly', 'Use Least Privilege', 'Assume Breach', '')]
        [string]$ZeroTrustPrinciple = '',
        [int]$ScoreWeight = 0,
        [bool]$ScopeExcluded = $false,
        [ValidateSet('Scored', 'Advisory', 'ManualReview', 'CoverageOnly', 'Informational')]
        [string]$ScoreEligibility = 'Scored',
        [ValidateSet('Control', 'ManualReview', 'Advisory', 'CoverageFailure', 'Informational', 'EngineFailure', 'ContractValidationFailure', '')]
        [string]$FindingType = '',
        [ValidateSet('Assessed', 'ManualReview', 'Incomplete', 'Failed', 'NotApplicable', '')]
        [string]$CoverageState = '',
        [ValidateSet('Collected', 'Derived', 'Missing', 'Unavailable', '')]
        [string]$EvidenceState = '',
        [ValidateSet('DirectConfiguration', 'DerivedConfiguration', 'AdvisorySignal', 'BusinessContextReview', 'ManualReview', 'IncompleteEvidence', 'Informational', '')]
        [string]$EvidenceQuality = '',
        [bool]$ManualReviewRequired = $false,
        [string]$ManualReviewNote = '',
        [string[]]$CoverageFailures = @(),
        [string[]]$CollectionWarnings = @(),
        [string[]]$ObjectIdentifiers = @(),
        [string]$CollectionTimestampUtc = ''
    )

    Test-FindingIdFormat -Id $Id

    if ($ScoreWeight -lt 0) {
        throw "Finding '$Id' has an invalid ScoreWeight value '$ScoreWeight'. ScoreWeight must be zero or greater."
    }

    [pscustomobject]@{
        SchemaVersion       = $script:AssessmentFindingSchemaVersion
        Id                 = $Id
        Title              = $Title
        Severity           = $Severity
        Status             = $Status
        Evidence           = $Evidence
        WhyItMatters       = $WhyItMatters
        RemediationKey     = $RemediationKey
        Category           = $Category
        AffectedObjects    = @($AffectedObjects | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
        Source             = $Source
        ZeroTrustPillar    = $ZeroTrustPillar
        ZeroTrustPrinciple = $ZeroTrustPrinciple
        ScoreWeight        = $ScoreWeight
        ScoreEligibility   = $ScoreEligibility
        ScopeExcluded      = $ScopeExcluded
        FindingType         = $FindingType
        CoverageState       = $CoverageState
        EvidenceState       = $EvidenceState
        EvidenceQuality     = $EvidenceQuality
        ManualReviewRequired = [bool]$ManualReviewRequired
        ManualReviewNote    = $ManualReviewNote
        CoverageFailures    = @(Get-UniqueTextArray -Items $CoverageFailures)
        CollectionWarnings  = @(Get-UniqueTextArray -Items $CollectionWarnings)
        ObjectIdentifiers   = @(Get-UniqueTextArray -Items $ObjectIdentifiers)
        CollectionTimestampUtc = $CollectionTimestampUtc
    }
}

function Resolve-AssessmentScoreEligibility {
    [CmdletBinding()]
    param(
        [string]$ScoreEligibility = '',
        [string]$EvidenceQuality = '',
        [string]$Status = '',
        [bool]$ManualReviewRequired = $false,
        [AllowNull()]$CoverageFailures = $null,
        [string]$FindingType = '',
        [bool]$ScopeExcluded = $false
    )

    $validScoreEligibility = @('Scored', 'Advisory', 'ManualReview', 'CoverageOnly', 'Informational')
    if ($validScoreEligibility -contains $ScoreEligibility) {
        return $ScoreEligibility
    }

    $coverageFailureCount = @(
        ConvertTo-PropertyObjectArray -InputObject $CoverageFailures |
            Where-Object { $null -ne $_ -and -not [string]::IsNullOrWhiteSpace([string]$_) }
    ).Count

    if ($Status -eq 'Error' -or $FindingType -eq 'CoverageFailure' -or $EvidenceQuality -eq 'IncompleteEvidence' -or $coverageFailureCount -gt 0) {
        return 'CoverageOnly'
    }

    if ($ManualReviewRequired -or $Status -eq 'Review' -or $EvidenceQuality -in @('BusinessContextReview', 'ManualReview')) {
        return 'ManualReview'
    }

    if ($EvidenceQuality -eq 'AdvisorySignal' -or $FindingType -eq 'Advisory') {
        return 'Advisory'
    }

    if ($EvidenceQuality -eq 'Informational' -or $FindingType -eq 'Informational' -or $ScopeExcluded) {
        return 'Informational'
    }

    return 'Scored'
}

function New-AssessmentEvidenceMetadata {
    [CmdletBinding()]
    param(
        [ValidateSet('DirectConfiguration', 'DerivedConfiguration', 'AdvisorySignal', 'BusinessContextReview', 'ManualReview', 'IncompleteEvidence', 'Informational', '')]
        [string]$EvidenceQuality = '',
        [ValidateSet('Scored', 'Advisory', 'ManualReview', 'CoverageOnly', 'Informational', '')]
        [string]$ScoreEligibility = '',
        [ValidateSet('Control', 'ManualReview', 'Advisory', 'CoverageFailure', 'Informational', 'EngineFailure', 'ContractValidationFailure', '')]
        [string]$FindingType = '',
        [ValidateSet('Assessed', 'ManualReview', 'Incomplete', 'Failed', 'NotApplicable', '')]
        [string]$CoverageState = '',
        [ValidateSet('Collected', 'Derived', 'Missing', 'Unavailable', '')]
        [string]$EvidenceState = '',
        [bool]$ManualReviewRequired = $false,
        [string]$ManualReviewNote = '',
        [AllowNull()][object[]]$CoverageFailures = @(),
        [AllowNull()][object[]]$CollectionWarnings = @(),
        [AllowNull()][object[]]$ObjectIdentifiers = @(),
        [AllowNull()][object[]]$SourceCommands = @(),
        [AllowNull()][object[]]$SourceApis = @(),
        [string]$CollectionTimestampUtc = '',
        [string]$Status = '',
        [bool]$ScopeExcluded = $false,
        [bool]$IncompleteEvidence = $false
    )

    $normalizedCoverageFailures = @(Get-UniqueTextArray -Items $CoverageFailures)
    $normalizedCollectionWarnings = @(Get-UniqueTextArray -Items $CollectionWarnings)
    $normalizedObjectIdentifiers = @(Get-UniqueTextArray -Items $ObjectIdentifiers)
    $normalizedSourceCommands = @(Get-UniqueTextArray -Items $SourceCommands)
    $normalizedSourceApis = @(Get-UniqueTextArray -Items $SourceApis)

    $resolvedEvidenceQuality = $EvidenceQuality
    if ($IncompleteEvidence) {
        $resolvedEvidenceQuality = 'IncompleteEvidence'
    }
    elseif ([string]::IsNullOrWhiteSpace($resolvedEvidenceQuality)) {
        if (@($normalizedCoverageFailures).Count -gt 0 -or $Status -eq 'Error') {
            $resolvedEvidenceQuality = 'IncompleteEvidence'
        }
        elseif ($ManualReviewRequired -or $Status -eq 'Review') {
            $resolvedEvidenceQuality = 'ManualReview'
        }
        else {
            $resolvedEvidenceQuality = 'DirectConfiguration'
        }
    }

    $resolvedScoreEligibility = Resolve-AssessmentScoreEligibility `
        -ScoreEligibility $ScoreEligibility `
        -EvidenceQuality $resolvedEvidenceQuality `
        -Status $Status `
        -ManualReviewRequired:$ManualReviewRequired `
        -CoverageFailures @($normalizedCoverageFailures) `
        -FindingType $FindingType `
        -ScopeExcluded:$ScopeExcluded

    $resolvedFindingType = $FindingType
    if ([string]::IsNullOrWhiteSpace($resolvedFindingType)) {
        switch ($resolvedScoreEligibility) {
            'CoverageOnly' { $resolvedFindingType = 'CoverageFailure' }
            'ManualReview' { $resolvedFindingType = 'ManualReview' }
            'Advisory' { $resolvedFindingType = 'Advisory' }
            'Informational' { $resolvedFindingType = 'Informational' }
            default { $resolvedFindingType = 'Control' }
        }
    }

    $resolvedCoverageState = $CoverageState
    if ([string]::IsNullOrWhiteSpace($resolvedCoverageState)) {
        if ($IncompleteEvidence -or @($normalizedCoverageFailures).Count -gt 0) {
            $resolvedCoverageState = if ($Status -eq 'Error') { 'Failed' } else { 'Incomplete' }
        }
        else {
            switch ($resolvedScoreEligibility) {
                'CoverageOnly' { $resolvedCoverageState = if ($Status -eq 'Error') { 'Failed' } else { 'Incomplete' } }
                'ManualReview' { $resolvedCoverageState = 'ManualReview' }
                'Informational' { $resolvedCoverageState = if ($ScopeExcluded -or $Status -eq 'NotApplicable') { 'NotApplicable' } else { 'Assessed' } }
                default { $resolvedCoverageState = if ($ScopeExcluded -or $Status -eq 'NotApplicable') { 'NotApplicable' } else { 'Assessed' } }
            }
        }
    }

    $resolvedEvidenceState = $EvidenceState
    if ([string]::IsNullOrWhiteSpace($resolvedEvidenceState)) {
        if ($IncompleteEvidence) {
            $resolvedEvidenceState = if ($Status -eq 'Error') { 'Unavailable' } else { 'Missing' }
        }
        else {
            switch ($resolvedEvidenceQuality) {
                'DerivedConfiguration' { $resolvedEvidenceState = 'Derived' }
                'IncompleteEvidence' { $resolvedEvidenceState = if ($Status -eq 'Error') { 'Unavailable' } else { 'Missing' } }
                default { $resolvedEvidenceState = 'Collected' }
            }
        }
    }

    [pscustomobject][ordered]@{
        ScoreEligibility     = $resolvedScoreEligibility
        FindingType          = $resolvedFindingType
        CoverageState        = $resolvedCoverageState
        EvidenceState        = $resolvedEvidenceState
        EvidenceQuality      = $resolvedEvidenceQuality
        ManualReviewRequired = [bool]$ManualReviewRequired
        ManualReviewNote     = if ([string]::IsNullOrWhiteSpace($ManualReviewNote)) { '' } else { $ManualReviewNote }
        CoverageFailures     = @($normalizedCoverageFailures)
        CollectionWarnings   = @($normalizedCollectionWarnings)
        ObjectIdentifiers    = @($normalizedObjectIdentifiers)
        SourceCommands       = @($normalizedSourceCommands)
        SourceApis           = @($normalizedSourceApis)
        CollectionTimestampUtc = $CollectionTimestampUtc
    }
}

function Set-AssessmentFindingMetadata {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowNull()]$Finding,
        [AllowNull()]$Metadata = $null,
        [AllowNull()]$DefaultMetadata = $null
    )

    if ($null -eq $Finding) {
        return $null
    }

    $findingEvidence = Get-PropertyValue -Object $Finding -Name 'Evidence'
    if ($null -eq $findingEvidence) {
        $findingEvidence = [pscustomobject]@{}
        $Finding | Add-Member -NotePropertyName 'Evidence' -NotePropertyValue $findingEvidence -Force
    }

    $merged = [ordered]@{}
    foreach ($sourceMetadata in @($DefaultMetadata, $Metadata)) {
        if ($null -eq $sourceMetadata) { continue }
        foreach ($property in @($sourceMetadata.PSObject.Properties)) {
            $merged[[string]$property.Name] = $property.Value
        }
    }

    $status = [string](Get-PropertyValue -Object $Finding -Name 'Status')
    $scopeExcluded = [bool](ConvertTo-BooleanFlag -Value (Get-PropertyValue -Object $Finding -Name 'ScopeExcluded') -Default $false)
    $manualReviewRequired = [bool](ConvertTo-BooleanFlag -Value $merged['ManualReviewRequired'] -Default $false)
    $coverageFailures = @(
        ConvertTo-PropertyObjectArray -InputObject $merged['CoverageFailures'] |
            Where-Object { $null -ne $_ -and -not [string]::IsNullOrWhiteSpace([string]$_) } |
            ForEach-Object { [string]$_ }
    )
    $collectionWarnings = @(
        ConvertTo-PropertyObjectArray -InputObject $merged['CollectionWarnings'] |
            Where-Object { $null -ne $_ -and -not [string]::IsNullOrWhiteSpace([string]$_) } |
            ForEach-Object { [string]$_ }
    )
    $objectIdentifiers = @(
        ConvertTo-PropertyObjectArray -InputObject $merged['ObjectIdentifiers'] |
            Where-Object { $null -ne $_ -and -not [string]::IsNullOrWhiteSpace([string]$_) } |
            ForEach-Object { [string]$_ }
    )
    if (@($objectIdentifiers).Count -eq 0) {
        $objectIdentifiers = @(
            ConvertTo-PropertyObjectArray -InputObject (Get-PropertyValue -Object $Finding -Name 'AffectedObjects') |
                Where-Object { $null -ne $_ -and -not [string]::IsNullOrWhiteSpace([string]$_) } |
                ForEach-Object { [string]$_ }
        )
    }

    $resolvedMetadata = New-AssessmentEvidenceMetadata `
        -EvidenceQuality ([string]$merged['EvidenceQuality']) `
        -ScoreEligibility ([string]$merged['ScoreEligibility']) `
        -FindingType ([string]$merged['FindingType']) `
        -CoverageState ([string]$merged['CoverageState']) `
        -EvidenceState ([string]$merged['EvidenceState']) `
        -ManualReviewRequired:$manualReviewRequired `
        -ManualReviewNote ([string]$merged['ManualReviewNote']) `
        -CoverageFailures @($coverageFailures) `
        -CollectionWarnings @($collectionWarnings) `
        -ObjectIdentifiers @($objectIdentifiers) `
        -SourceCommands @(
            ConvertTo-PropertyObjectArray -InputObject $merged['SourceCommands'] |
                Where-Object { $null -ne $_ } |
                ForEach-Object { [string]$_ }
        ) `
        -SourceApis @(
            ConvertTo-PropertyObjectArray -InputObject $merged['SourceApis'] |
                Where-Object { $null -ne $_ } |
                ForEach-Object { [string]$_ }
        ) `
        -CollectionTimestampUtc ([string]$merged['CollectionTimestampUtc']) `
        -Status $status `
        -ScopeExcluded:$scopeExcluded

    $findingEvidence | Add-Member -NotePropertyName 'EvidenceQuality' -NotePropertyValue ([string]$resolvedMetadata.EvidenceQuality) -Force
    $findingEvidence | Add-Member -NotePropertyName 'CoverageState' -NotePropertyValue ([string]$resolvedMetadata.CoverageState) -Force
    $findingEvidence | Add-Member -NotePropertyName 'EvidenceState' -NotePropertyValue ([string]$resolvedMetadata.EvidenceState) -Force
    $findingEvidence | Add-Member -NotePropertyName 'ManualReviewRequired' -NotePropertyValue ([bool]$resolvedMetadata.ManualReviewRequired) -Force
    $findingEvidence | Add-Member -NotePropertyName 'ManualReviewNote' -NotePropertyValue ([string]$resolvedMetadata.ManualReviewNote) -Force
    $findingEvidence | Add-Member -NotePropertyName 'CoverageFailures' -NotePropertyValue @($resolvedMetadata.CoverageFailures) -Force
    $findingEvidence | Add-Member -NotePropertyName 'CollectionWarnings' -NotePropertyValue @($resolvedMetadata.CollectionWarnings) -Force
    $findingEvidence | Add-Member -NotePropertyName 'ObjectIdentifiers' -NotePropertyValue @($resolvedMetadata.ObjectIdentifiers) -Force
    $findingEvidence | Add-Member -NotePropertyName 'CollectionTimestampUtc' -NotePropertyValue ([string]$resolvedMetadata.CollectionTimestampUtc) -Force
    $findingEvidence | Add-Member -NotePropertyName 'SourceCommands' -NotePropertyValue @($resolvedMetadata.SourceCommands) -Force
    $findingEvidence | Add-Member -NotePropertyName 'SourceApis' -NotePropertyValue @($resolvedMetadata.SourceApis) -Force

    $Finding | Add-Member -NotePropertyName 'SchemaVersion' -NotePropertyValue $script:AssessmentFindingSchemaVersion -Force
    $Finding | Add-Member -NotePropertyName 'ScoreEligibility' -NotePropertyValue ([string]$resolvedMetadata.ScoreEligibility) -Force
    $Finding | Add-Member -NotePropertyName 'FindingType' -NotePropertyValue ([string]$resolvedMetadata.FindingType) -Force
    $Finding | Add-Member -NotePropertyName 'CoverageState' -NotePropertyValue ([string]$resolvedMetadata.CoverageState) -Force
    $Finding | Add-Member -NotePropertyName 'EvidenceState' -NotePropertyValue ([string]$resolvedMetadata.EvidenceState) -Force
    $Finding | Add-Member -NotePropertyName 'EvidenceQuality' -NotePropertyValue ([string]$resolvedMetadata.EvidenceQuality) -Force
    $Finding | Add-Member -NotePropertyName 'ManualReviewRequired' -NotePropertyValue ([bool]$resolvedMetadata.ManualReviewRequired) -Force
    $Finding | Add-Member -NotePropertyName 'ManualReviewNote' -NotePropertyValue ([string]$resolvedMetadata.ManualReviewNote) -Force
    $Finding | Add-Member -NotePropertyName 'CoverageFailures' -NotePropertyValue @($resolvedMetadata.CoverageFailures) -Force
    $Finding | Add-Member -NotePropertyName 'CollectionWarnings' -NotePropertyValue @($resolvedMetadata.CollectionWarnings) -Force
    $Finding | Add-Member -NotePropertyName 'ObjectIdentifiers' -NotePropertyValue @($resolvedMetadata.ObjectIdentifiers) -Force
    $Finding | Add-Member -NotePropertyName 'CollectionTimestampUtc' -NotePropertyValue ([string]$resolvedMetadata.CollectionTimestampUtc) -Force

    return $Finding
}

function Get-RemediationContent {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][hashtable]$RemediationMap,
        [Parameter(Mandatory)][string]$RemediationKey
    )

    if ($RemediationMap.ContainsKey($RemediationKey)) {
        return $RemediationMap[$RemediationKey]
    }

    return [pscustomobject]@{
        Title      = $RemediationKey
        What       = 'Remediation guidance is pending for this finding.'
        Why        = ''
        How        = @()
        Validate   = @()
        References = @()
        OwnerHint  = ''
    }
}

function Test-RemediationMap {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][hashtable]$RemediationMap,
        [Parameter(Mandatory)][string[]]$RequiredKeys
    )

    $requiredFields = @(
        'title',
        'what',
        'why',
        'how',
        'validate',
        'references',
        'ownerHint',
        'zeroTrustPillar',
        'ztPrinciple',
        'scoreWeight'
    )
    $stringFields = @('title', 'what', 'why', 'ownerHint')
    $arrayFields = @('how', 'validate', 'references')
    $validRemediationPillars = @('Devices', 'Applications', 'Network', 'Infrastructure', 'Data', '')
    $validPrinciples = @('Verify Explicitly', 'Use Least Privilege', 'Assume Breach', '')
    $missingKeys = @($RequiredKeys | Where-Object { -not $RemediationMap.ContainsKey($_) } | Sort-Object -Unique)
    $malformedByKey = [ordered]@{}

    $getEntryProperty = {
        param(
            [AllowNull()]$Entry,
            [Parameter(Mandatory)][string]$FieldName
        )

        if ($null -eq $Entry) {
            return $null
        }

        if ($Entry -is [System.Collections.IDictionary]) {
            foreach ($keyName in $Entry.Keys) {
                if ([string]::Equals([string]$keyName, $FieldName, [System.StringComparison]::OrdinalIgnoreCase)) {
                    $rawValue = $Entry[$keyName]
                    return [pscustomobject]@{
                        Name            = [string]$keyName
                        TypeNameOfValue = if ($null -ne $rawValue) { [string]$rawValue.GetType().FullName } else { '' }
                        Value           = $rawValue
                    }
                }
            }
        }

        foreach ($property in $Entry.PSObject.Properties) {
            if ([string]::Equals([string]$property.Name, $FieldName, [System.StringComparison]::OrdinalIgnoreCase)) {
                return [pscustomobject]@{
                    Name            = [string]$property.Name
                    TypeNameOfValue = [string]$property.TypeNameOfValue
                    Value           = $property.Value
                }
            }
        }

        return $null
    }

    $testArrayLikeType = {
        param(
            [string]$TypeName,
            [AllowNull()]$Value = $null
        )

        if ($Value -is [System.Array] -or
            $Value -is [System.Collections.ArrayList] -or
            $Value -is [System.Collections.IList]) {
            return $true
        }

        if ([string]::IsNullOrWhiteSpace($TypeName)) {
            return $false
        }

        return (
            $TypeName -match '\[\]$' -or
            $TypeName -like 'System.Collections.ArrayList' -or
            $TypeName -like 'System.Collections.Generic.List*'
        )
    }

    foreach ($key in @($RequiredKeys | Sort-Object -Unique)) {
        if (-not $RemediationMap.ContainsKey($key)) {
            continue
        }

        $entry = $RemediationMap[$key]
        $entryErrors = @()
        if ($null -eq $entry) {
            $entryErrors += 'entry is null'
            $malformedByKey[$key] = @($entryErrors)
            continue
        }

        foreach ($fieldName in $requiredFields) {
            $matchedProperty = & $getEntryProperty -Entry $entry -FieldName $fieldName

            if ($null -eq $matchedProperty) {
                $entryErrors += "missing required field '$fieldName'"
                continue
            }

            $value = $matchedProperty.Value

            if ($fieldName -in $arrayFields) {
                if (-not (& $testArrayLikeType -TypeName ([string]$matchedProperty.TypeNameOfValue) -Value $value)) {
                    $entryErrors += "field '$fieldName' must be an array"
                    continue
                }

                $populatedItems = @(
                    @($value) |
                        Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) }
                )
                if ($populatedItems.Count -eq 0) {
                    $entryErrors += "field '$fieldName' must contain at least one value"
                }

                continue
            }

            if ($fieldName -in $stringFields) {
                if ([string]::IsNullOrWhiteSpace([string]$value)) {
                    $entryErrors += "field '$fieldName' must not be empty"
                }
                continue
            }

            if ($fieldName -eq 'zeroTrustPillar') {
                $pillarValue = [string]$value
                if ([string]::IsNullOrWhiteSpace($pillarValue)) {
                    $entryErrors += "field 'zeroTrustPillar' must not be empty"
                }
                elseif ($validRemediationPillars -notcontains $pillarValue) {
                    $entryErrors += "field 'zeroTrustPillar' has invalid value '$pillarValue'"
                }
                continue
            }

            if ($fieldName -eq 'ztPrinciple') {
                $principleValue = [string]$value
                if ($validPrinciples -notcontains $principleValue) {
                    $entryErrors += "field 'ztPrinciple' has invalid value '$principleValue'"
                }
                continue
            }

            if ($fieldName -eq 'scoreWeight') {
                $numericScoreWeight = 0.0
                if (-not [double]::TryParse([string]$value, [ref]$numericScoreWeight)) {
                    $entryErrors += "field 'scoreWeight' must be numeric"
                }
                elseif ($numericScoreWeight -lt 0) {
                    $entryErrors += "field 'scoreWeight' must be non-negative"
                }
            }
        }

        if ($entryErrors.Count -gt 0) {
            $malformedByKey[$key] = @($entryErrors)
        }
    }

    if ($missingKeys.Count -gt 0 -or $malformedByKey.Count -gt 0) {
        $messages = @('Remediation metadata validation failed.')

        if ($missingKeys.Count -gt 0) {
            $messages += 'Missing keys:'
            foreach ($missingKey in $missingKeys) {
                $messages += " - $missingKey"
            }
        }

        if ($malformedByKey.Count -gt 0) {
            $messages += 'Malformed keys:'
            foreach ($malformedKey in @($malformedByKey.Keys | Sort-Object)) {
                $messages += " - $malformedKey"
                foreach ($entryError in @($malformedByKey[$malformedKey])) {
                    $messages += "   * $entryError"
                }
            }
        }

        throw ($messages -join "`n")
    }
}

function Test-FindingContract {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Findings
    )

    $requiredProperties = @(
        'SchemaVersion',
        'Id',
        'Title',
        'Severity',
        'Status',
        'Evidence',
        'WhyItMatters',
        'RemediationKey',
        'Category',
        'AffectedObjects',
        'Source',
        'ZeroTrustPillar',
        'ZeroTrustPrinciple',
        'ScoreWeight',
        'ScoreEligibility',
        'ScopeExcluded',
        'FindingType',
        'CoverageState',
        'EvidenceState',
        'EvidenceQuality',
        'ManualReviewRequired',
        'ManualReviewNote',
        'CoverageFailures',
        'CollectionWarnings',
        'ObjectIdentifiers',
        'CollectionTimestampUtc'
    )

    $validSeverities = @('Critical', 'High', 'Medium', 'Low', 'Informational')
    $validStatuses = @('Failed', 'Review', 'Passed', 'NotApplicable', 'Error')
    $validCategories = @(
        'Tenant Hygiene',
        'Conditional Access',
        'Privileged Access',
        'Authentication Methods',
        'Application Governance',
        'Data Protection',
        'Network Security',
        'Device Security',
        'Hybrid Identity',
        'Infrastructure',
        'Email Security',
        'Collaboration Security',
        'Threat Protection',
        ''
    )
    $validSources = @('Bench', 'CAP', 'Roles', 'Apps', 'Infra', 'EXO', 'SPO', 'Teams', 'Defender', '')
    $validPillars = @('Devices', 'Applications', 'Network', 'Infrastructure', 'Data', '')
    $validPrinciples = @('Verify Explicitly', 'Use Least Privilege', 'Assume Breach', '')
    $validScoreEligibility = @('Scored', 'Advisory', 'ManualReview', 'CoverageOnly', 'Informational')
    $validFindingTypes = @('Control', 'ManualReview', 'Advisory', 'CoverageFailure', 'Informational', 'EngineFailure', 'ContractValidationFailure', '')
    $validCoverageStates = @('Assessed', 'ManualReview', 'Incomplete', 'Failed', 'NotApplicable', '')
    $validEvidenceStates = @('Collected', 'Derived', 'Missing', 'Unavailable', '')
    $validEvidenceQualities = @('DirectConfiguration', 'DerivedConfiguration', 'AdvisorySignal', 'BusinessContextReview', 'ManualReview', 'IncompleteEvidence', 'Informational', '')
    $errors = @()

    foreach ($finding in @($Findings)) {
        $findingId = [string](Get-PropertyValue -Object $finding -Name 'Id')
        if ([string]::IsNullOrWhiteSpace($findingId)) {
            $findingId = '<missing-id>'
        }

        foreach ($propertyName in $requiredProperties) {
            if ($null -eq $finding.PSObject.Properties[$propertyName]) {
                $errors += "[$findingId] is missing required property '$propertyName'."
            }
        }

        if ($findingId -eq '<missing-id>') {
            continue
        }

        try {
            Test-FindingIdFormat -Id $finding.Id
        }
        catch {
            $errors += $_.Exception.Message
        }

        $schemaVersion = $null
        try { $schemaVersion = [int](Get-PropertyValue -Object $finding -Name 'SchemaVersion') } catch { $schemaVersion = $null }
        if ($schemaVersion -ne $script:AssessmentFindingSchemaVersion) {
            $errors += "[$findingId] SchemaVersion '$schemaVersion' is invalid. Expected '$script:AssessmentFindingSchemaVersion'."
        }

        if ([string]::IsNullOrWhiteSpace([string]$finding.Title)) {
            $errors += "[$findingId] Title must not be empty."
        }

        if ($validSeverities -notcontains [string]$finding.Severity) {
            $errors += "[$findingId] Severity '$([string]$finding.Severity)' is invalid."
        }

        if ($validStatuses -notcontains [string]$finding.Status) {
            $errors += "[$findingId] Status '$([string]$finding.Status)' is invalid."
        }

        if ($null -eq $finding.Evidence) {
            $errors += "[$findingId] Evidence must not be null."
        }

        if ([string]::IsNullOrWhiteSpace([string]$finding.WhyItMatters)) {
            $errors += "[$findingId] WhyItMatters must not be empty."
        }

        if ([string]::IsNullOrWhiteSpace([string]$finding.RemediationKey)) {
            $errors += "[$findingId] RemediationKey must not be empty."
        }

        if ($validCategories -notcontains [string]$finding.Category) {
            $errors += "[$findingId] Category '$([string]$finding.Category)' is invalid."
        }

        if (-not ($finding.AffectedObjects -is [System.Array])) {
            $errors += "[$findingId] AffectedObjects must be an array."
        }

        if ($validSources -notcontains [string]$finding.Source) {
            $errors += "[$findingId] Source '$([string]$finding.Source)' is invalid."
        }

        if ($validPillars -notcontains [string]$finding.ZeroTrustPillar) {
            $errors += "[$findingId] ZeroTrustPillar '$([string]$finding.ZeroTrustPillar)' is invalid."
        }

        if ($validPrinciples -notcontains [string]$finding.ZeroTrustPrinciple) {
            $errors += "[$findingId] ZeroTrustPrinciple '$([string]$finding.ZeroTrustPrinciple)' is invalid."
        }

        if ($finding.ScoreWeight -isnot [int] -and $finding.ScoreWeight -isnot [long]) {
            $errors += "[$findingId] ScoreWeight must be an integer."
        }
        elseif ([int]$finding.ScoreWeight -lt 0) {
            $errors += "[$findingId] ScoreWeight must be non-negative."
        }

        if ($validScoreEligibility -notcontains [string]$finding.ScoreEligibility) {
            $errors += "[$findingId] ScoreEligibility '$([string]$finding.ScoreEligibility)' is invalid."
        }

        if ($finding.ScopeExcluded -isnot [bool]) {
            $errors += "[$findingId] ScopeExcluded must be boolean."
        }

        if ($validFindingTypes -notcontains [string]$finding.FindingType) {
            $errors += "[$findingId] FindingType '$([string]$finding.FindingType)' is invalid."
        }

        if ($validCoverageStates -notcontains [string]$finding.CoverageState) {
            $errors += "[$findingId] CoverageState '$([string]$finding.CoverageState)' is invalid."
        }

        if ($validEvidenceStates -notcontains [string]$finding.EvidenceState) {
            $errors += "[$findingId] EvidenceState '$([string]$finding.EvidenceState)' is invalid."
        }

        if ($validEvidenceQualities -notcontains [string]$finding.EvidenceQuality) {
            $errors += "[$findingId] EvidenceQuality '$([string]$finding.EvidenceQuality)' is invalid."
        }

        if ($finding.ManualReviewRequired -isnot [bool]) {
            $errors += "[$findingId] ManualReviewRequired must be boolean."
        }

        foreach ($arrayProperty in @('CoverageFailures', 'CollectionWarnings', 'ObjectIdentifiers')) {
            $propertyValue = $finding.PSObject.Properties[$arrayProperty].Value
            if (-not ($propertyValue -is [System.Array] -or
                      $propertyValue -is [System.Collections.ArrayList] -or
                      $propertyValue -is [System.Collections.IList])) {
                $errors += "[$findingId] $arrayProperty must be an array."
            }
        }
    }

    if ($errors.Count -gt 0) {
        throw ("Finding contract validation failed:`n{0}" -f ($errors -join "`n"))
    }

    return $true
}

function Sort-FindingsBySeverity {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Findings
    )

    $severityOrder = @{
        Critical      = 0
        High          = 1
        Medium        = 2
        Low           = 3
        Informational = 4
    }

    $statusOrder = @{
        Failed        = 0
        Review        = 1
        Error         = 2
        Passed        = 3
        NotApplicable = 4
    }

    @(
        $Findings | Sort-Object `
            @{ Expression = { $severityOrder[[string]$_.Severity] } }, `
            @{ Expression = { $statusOrder[[string]$_.Status] } }, `
            @{ Expression = { [string]$_.Id } }
    )
}

function Resolve-AssessmentScoringPolicy {
    [CmdletBinding()]
    param(
        [AllowNull()]$ScoringPolicy = $null
    )

    $defaults = [ordered]@{
        StatusCredit = [pscustomobject]@{
            Passed        = 1.0
            Review        = 0.0
            Failed        = 0.0
            Error         = 0.0
            NotApplicable = 0.0
        }
        StatusCountsTowardPossible = [pscustomobject]@{
            Passed        = $true
            Review        = $true
            Failed        = $true
            Error         = $true
            NotApplicable = $false
        }
        WithholdScoreOnEngineFailure             = $true
        WithholdScoreOnCoverageGap               = $true
        WithholdScoreOnContractValidationFailure = $true
        WithholdScoreOnManualReviewOnlyCoverage  = $false
        ScoringMode                              = 'BestEffort'
    }

    if ($null -eq $ScoringPolicy) {
        return [pscustomobject]$defaults
    }

    $incomingStatusCredit = Get-PropertyValue -Object $ScoringPolicy -Name 'StatusCredit'
    if ($null -ne $incomingStatusCredit) {
        $resolvedCredit = [ordered]@{}
        foreach ($statusName in @('Passed', 'Review', 'Failed', 'Error', 'NotApplicable')) {
            $rawValue = Get-PropertyValue -Object $incomingStatusCredit -Name $statusName
            if ($null -ne $rawValue) {
                try {
                    $resolvedCredit[$statusName] = [double]$rawValue
                }
                catch {
                    $resolvedCredit[$statusName] = [double](Get-PropertyValue -Object $defaults.StatusCredit -Name $statusName)
                }
            }
            else {
                $resolvedCredit[$statusName] = [double](Get-PropertyValue -Object $defaults.StatusCredit -Name $statusName)
            }
        }

        $defaults['StatusCredit'] = [pscustomobject]$resolvedCredit
    }

    $incomingCounts = Get-PropertyValue -Object $ScoringPolicy -Name 'StatusCountsTowardPossible'
    if ($null -ne $incomingCounts) {
        $resolvedCounts = [ordered]@{}
        foreach ($statusName in @('Passed', 'Review', 'Failed', 'Error', 'NotApplicable')) {
            $resolvedCounts[$statusName] = [bool](
                ConvertTo-BooleanFlag `
                    -Value (Get-PropertyValue -Object $incomingCounts -Name $statusName) `
                    -Default ([bool](Get-PropertyValue -Object $defaults.StatusCountsTowardPossible -Name $statusName))
            )
        }

        $defaults['StatusCountsTowardPossible'] = [pscustomobject]$resolvedCounts
    }

    foreach ($key in @(
        'WithholdScoreOnEngineFailure',
        'WithholdScoreOnCoverageGap',
        'WithholdScoreOnContractValidationFailure',
        'WithholdScoreOnManualReviewOnlyCoverage'
    )) {
        $rawValue = Get-PropertyValue -Object $ScoringPolicy -Name $key
        if ($null -ne $rawValue) {
            $defaults[$key] = [bool](ConvertTo-BooleanFlag -Value $rawValue -Default $defaults[$key])
        }
    }

    $scoringMode = [string](Get-PropertyValue -Object $ScoringPolicy -Name 'ScoringMode')
    if ($scoringMode -in @('Strict', 'BestEffort')) {
        $defaults['ScoringMode'] = $scoringMode
    }

    return [pscustomobject]$defaults
}

function Get-PostureScore {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Findings,
        [AllowNull()]$ScoringPolicy = $null
    )

    $normalizedFindings = @(
        ConvertTo-PropertyObjectArray -InputObject $Findings |
            Where-Object { $null -ne $_ }
    )

    $resolvedPolicy = Resolve-AssessmentScoringPolicy -ScoringPolicy $ScoringPolicy
    if (@($normalizedFindings).Count -eq 0) {
        return [pscustomobject]@{
            OverallScore             = $null
            ScorePublishable         = $false
            CoverageIncomplete       = $true
            CoverageState            = 'Incomplete'
            Earned                   = 0
            Possible                 = 0
            PillarScores             = @()
            CoverageWarnings         = @('No findings were produced in this run, so no posture score can be computed.')
            FailedEngines            = @()
            ManualReviewHeavyPillars = @()
            ContractValidationFailed = $false
            CoverageGapFindingIds    = @()
            ScoredFindingCount       = 0
            AdvisoryFindingCount     = 0
            ManualReviewFindingCount = 0
            CoverageFindingCount     = 0
            InformationalFindingCount = 0
            ScoreWithheldReasons     = @('No findings were produced in this run.')
            ScoringMode              = [string](Get-PropertyValue -Object (Resolve-AssessmentScoringPolicy -ScoringPolicy $ScoringPolicy) -Name 'ScoringMode')
        }
    }
    $statusCredit = Get-PropertyValue -Object $resolvedPolicy -Name 'StatusCredit'
    $statusCountsTowardPossible = Get-PropertyValue -Object $resolvedPolicy -Name 'StatusCountsTowardPossible'
    $withholdScoreOnEngineFailure = [bool](ConvertTo-BooleanFlag -Value (Get-PropertyValue -Object $resolvedPolicy -Name 'WithholdScoreOnEngineFailure') -Default $true)
    $withholdScoreOnCoverageGap = [bool](ConvertTo-BooleanFlag -Value (Get-PropertyValue -Object $resolvedPolicy -Name 'WithholdScoreOnCoverageGap') -Default $true)
    $withholdScoreOnContractValidationFailure = [bool](ConvertTo-BooleanFlag -Value (Get-PropertyValue -Object $resolvedPolicy -Name 'WithholdScoreOnContractValidationFailure') -Default $true)
    $withholdScoreOnManualReviewOnlyCoverage = [bool](ConvertTo-BooleanFlag -Value (Get-PropertyValue -Object $resolvedPolicy -Name 'WithholdScoreOnManualReviewOnlyCoverage') -Default $true)
    $scoringMode = [string](Get-PropertyValue -Object $resolvedPolicy -Name 'ScoringMode')

    $overallEarned = 0.0
    $overallPossible = 0.0
    $engineErrorFindings = @()
    $coverageWarnings = New-Object System.Collections.Generic.List[string]
    $allCoverageGapFindingIds = New-Object System.Collections.Generic.List[string]
    $coverageBlockingFindingIds = New-Object System.Collections.Generic.List[string]
    $scoreWithheldReasons = New-Object System.Collections.Generic.List[string]
    $contractValidationFailed = $false
    $scoredFindingCount = 0
    $advisoryFindingCount = 0
    $manualReviewFindingCount = 0
    $coverageFindingCount = 0
    $informationalFindingCount = 0

    foreach ($finding in @($normalizedFindings)) {
        $status = [string](Get-PropertyValue -Object $finding -Name 'Status')
        if ([string]::IsNullOrWhiteSpace($status)) {
            $status = 'Unknown'
        }
        $scoreEligibility = [string](Get-PropertyValue -Object $finding -Name 'ScoreEligibility')
        if ([string]::IsNullOrWhiteSpace($scoreEligibility)) {
            $scoreEligibility = Resolve-AssessmentScoreEligibility `
                -EvidenceQuality ([string](Get-PropertyValue -Object $finding -Name 'EvidenceQuality')) `
                -Status $status `
                -ManualReviewRequired:[bool](ConvertTo-BooleanFlag -Value (Get-PropertyValue -Object $finding -Name 'ManualReviewRequired') -Default $false) `
                -CoverageFailures (Get-PropertyValue -Object $finding -Name 'CoverageFailures') `
                -FindingType ([string](Get-PropertyValue -Object $finding -Name 'FindingType')) `
                -ScopeExcluded:[bool](ConvertTo-BooleanFlag -Value (Get-PropertyValue -Object $finding -Name 'ScopeExcluded') -Default $false)
        }

        $weight = 0.0
        try {
            $weight = [double](Get-PropertyValue -Object $finding -Name 'ScoreWeight')
        }
        catch {
            $weight = 0.0
        }
        if ($weight -lt 0) { $weight = 0.0 }

        $scopeExcluded = [bool](ConvertTo-BooleanFlag -Value (Get-PropertyValue -Object $finding -Name 'ScopeExcluded') -Default $false)

        switch ($scoreEligibility) {
            'Scored' { $scoredFindingCount++ }
            'Advisory' { $advisoryFindingCount++ }
            'ManualReview' { $manualReviewFindingCount++ }
            'CoverageOnly' { $coverageFindingCount++ }
            default { $informationalFindingCount++ }
        }

        if ($scoreEligibility -eq 'Scored' -and $status -ne 'NotApplicable' -and -not $scopeExcluded) {
            $countsTowardPossible = [bool](ConvertTo-BooleanFlag -Value (Get-PropertyValue -Object $statusCountsTowardPossible -Name $status) -Default $false)
            $credit = 0.0
            $rawCredit = Get-PropertyValue -Object $statusCredit -Name $status
            if ($null -ne $rawCredit) {
                try {
                    $credit = [double]$rawCredit
                }
                catch {
                    $credit = 0.0
                }
            }
            if ($countsTowardPossible) {
                $overallPossible += $weight
                $overallEarned += ($weight * $credit)
            }
        }

        if (Test-IsEngineErrorFinding -Finding $finding) {
            $engineErrorFindings += $finding
            $title = [string](Get-PropertyValue -Object $finding -Name 'Title')
            $evidence = Get-PropertyValue -Object $finding -Name 'Evidence'
            $errorText = [string](Get-PropertyValue -Object $evidence -Name 'Error')
            if ($title -match 'contract validation' -or $errorText -match 'contract validation|Finding contract validation failed') {
                $contractValidationFailed = $true
            }
        }

        $findingId = [string](Get-PropertyValue -Object $finding -Name 'Id')
        $isCoverageGapFinding = (Test-IsAssessmentCoverageGapFinding -Finding $finding)
        if ($isCoverageGapFinding -and -not [string]::IsNullOrWhiteSpace($findingId)) {
            $allCoverageGapFindingIds.Add($findingId)
            if (Test-IsCoverageBlockingFinding -Finding $finding) {
                $coverageBlockingFindingIds.Add($findingId)
            }
        }
    }

    $failedEngines = Get-UniqueTextArray -Items @(
        foreach ($finding in @($engineErrorFindings)) {
            Get-EngineDisplayName `
                -Source ([string](Get-PropertyValue -Object $finding -Name 'Source')) `
                -Id ([string](Get-PropertyValue -Object $finding -Name 'Id'))
        }
    )

    if (@($failedEngines).Count -gt 0) {
        $coverageWarnings.Add(('Coverage incomplete: failed or incomplete engines: {0}.' -f (@($failedEngines) -join ', ')))
        $scoreWithheldReasons.Add(('Failed or incomplete engines: {0}.' -f (@($failedEngines) -join ', ')))
    }

    if ($contractValidationFailed) {
        $coverageWarnings.Add('Coverage incomplete: one or more engines failed contract validation and were converted to error findings.')
        $scoreWithheldReasons.Add('One or more findings failed contract validation.')
    }

    $coverageGapFindingIds = Get-UniqueTextArray -Items @($allCoverageGapFindingIds)
    $mandatoryCoverageBlockingFindingIds = Get-UniqueTextArray -Items @($coverageBlockingFindingIds)
    if (@($coverageGapFindingIds).Count -gt 0) {
        $coverageWarnings.Add(('Coverage incomplete: {0} findings were marked with incomplete evidence or collection gaps.' -f @($coverageGapFindingIds).Count))
    }
    if (@($mandatoryCoverageBlockingFindingIds).Count -gt 0) {
        $coverageWarnings.Add(('Mandatory coverage blockers remain for {0} findings.' -f @($mandatoryCoverageBlockingFindingIds).Count))
        $scoreWithheldReasons.Add(('Mandatory coverage-blocking findings present: {0}.' -f @($mandatoryCoverageBlockingFindingIds).Count))
    }

    $pillarScores = @(
        foreach ($group in @($normalizedFindings | Group-Object -Property ZeroTrustPillar)) {
            $pillarGroupName = [string]$group.Name
            $pillarName = if ([string]::IsNullOrWhiteSpace($pillarGroupName)) { 'Unmapped' } else { $pillarGroupName }
            $pillarEarned = 0.0
            $pillarPossible = 0.0
            $manualReviewWeight = 0.0
            $advisoryWeight = 0.0
            $pillarCoverageGap = $false

            foreach ($finding in @($group.Group)) {
                $status = [string](Get-PropertyValue -Object $finding -Name 'Status')
                $scoreEligibility = [string](Get-PropertyValue -Object $finding -Name 'ScoreEligibility')
                $weight = 0.0
                try { $weight = [double](Get-PropertyValue -Object $finding -Name 'ScoreWeight') } catch { $weight = 0.0 }
                if ($weight -lt 0) { $weight = 0.0 }

                $scopeExcluded = [bool](ConvertTo-BooleanFlag -Value (Get-PropertyValue -Object $finding -Name 'ScopeExcluded') -Default $false)
                if ($scoreEligibility -eq 'Scored' -and $status -ne 'NotApplicable' -and -not $scopeExcluded) {
                    $countsTowardPossible = [bool](ConvertTo-BooleanFlag -Value (Get-PropertyValue -Object $statusCountsTowardPossible -Name $status) -Default $false)
                    $credit = 0.0
                    $rawCredit = Get-PropertyValue -Object $statusCredit -Name $status
                    if ($null -ne $rawCredit) { try { $credit = [double]$rawCredit } catch { $credit = 0.0 } }
                    if ($countsTowardPossible) {
                        $pillarPossible += $weight
                        $pillarEarned += ($weight * $credit)
                    }
                }
                elseif ($scoreEligibility -eq 'ManualReview') { $manualReviewWeight += $weight }
                elseif ($scoreEligibility -eq 'Advisory') { $advisoryWeight += $weight }

                if (Test-IsAssessmentCoverageGapFinding -Finding $finding) {
                    $pillarCoverageGap = $true
                }
            }

            $pillarFailedEngines = Get-UniqueTextArray -Items @(
                foreach ($finding in @($engineErrorFindings)) {
                    $findingPillar = [string](Get-PropertyValue -Object $finding -Name 'ZeroTrustPillar')
                    if ([string]::Equals($findingPillar, $pillarGroupName, [System.StringComparison]::OrdinalIgnoreCase)) {
                        Get-EngineDisplayName -Source ([string](Get-PropertyValue -Object $finding -Name 'Source')) -Id ([string](Get-PropertyValue -Object $finding -Name 'Id'))
                    }
                }
            )

            $manualReviewHeavy = (($pillarPossible -eq 0 -and $manualReviewWeight -gt 0) -or ($pillarPossible -gt 0 -and (($manualReviewWeight / $pillarPossible) -gt 0.7)))
            $coverageNoteParts = @()
            if (@($pillarFailedEngines).Count -gt 0) {
                $coverageNoteParts += ('Coverage incomplete: failed or incomplete engines in this pillar: {0}.' -f (@($pillarFailedEngines) -join ', '))
            }
            if ($pillarCoverageGap) {
                $coverageNoteParts += 'Collection gaps or incomplete evidence affect one or more findings in this pillar.'
            }
            if ($manualReviewHeavy) {
                $coverageNoteParts += 'Manual review findings dominate the weighted controls in this pillar.'
            }
            if ($pillarPossible -eq 0 -and @($pillarFailedEngines).Count -eq 0) {
                $coverageNoteParts += 'Not assessed in this run.'
            }

            $coverageIncompletePillar = (@($pillarFailedEngines).Count -gt 0 -or $pillarCoverageGap -or $manualReviewHeavy)
            $coverageStatus = if ($coverageIncompletePillar) { 'Partial' } elseif ($pillarPossible -eq 0) { 'NotAssessed' } else { 'Assessed' }

            [pscustomobject]@{
                Pillar             = $pillarName
                Score              = if ($pillarPossible -gt 0) { [int][Math]::Round(($pillarEarned / $pillarPossible) * 100, 0) } else { 0 }
                Earned             = [int][Math]::Round($pillarEarned, 0)
                Possible           = [int][Math]::Round($pillarPossible, 0)
                ManualReviewWeight = [int][Math]::Round($manualReviewWeight, 0)
                AdvisoryWeight     = [int][Math]::Round($advisoryWeight, 0)
                ManualReviewHeavy  = [bool]$manualReviewHeavy
                CoverageStatus     = $coverageStatus
                CoverageIncomplete = [bool]$coverageIncompletePillar
                CoverageNote       = [string]($coverageNoteParts -join ' ')
                FailedEngines      = @($pillarFailedEngines)
            }
        }
    )

    $manualReviewHeavyPillars = Get-UniqueTextArray -Items @(
        foreach ($pillar in @($pillarScores)) {
            if (ConvertTo-BooleanFlag -Value (Get-PropertyValue -Object $pillar -Name 'ManualReviewHeavy') -Default $false) {
                [string](Get-PropertyValue -Object $pillar -Name 'Pillar')
            }
        }
    )
    if (@($manualReviewHeavyPillars).Count -gt 0) {
        $coverageWarnings.Add(('Manual review required: score interpretation limited for impacted domains: {0}.' -f (@($manualReviewHeavyPillars) -join ', ')))
        if ($withholdScoreOnManualReviewOnlyCoverage -and $scoringMode -eq 'Strict') {
            $scoreWithheldReasons.Add(('Manual-review-heavy pillars: {0}.' -f (@($manualReviewHeavyPillars) -join ', ')))
        }
    }

    $coverageIncomplete = (@($failedEngines).Count -gt 0 -or $contractValidationFailed -or @($coverageGapFindingIds).Count -gt 0)
    $scorePublishable = $true
    if ($withholdScoreOnEngineFailure -and @($failedEngines).Count -gt 0) { $scorePublishable = $false }
    if ($withholdScoreOnContractValidationFailure -and $contractValidationFailed) { $scorePublishable = $false }
    if ($withholdScoreOnCoverageGap -and @($mandatoryCoverageBlockingFindingIds).Count -gt 0) { $scorePublishable = $false }
    if ($withholdScoreOnManualReviewOnlyCoverage -and $scoringMode -eq 'Strict' -and @($manualReviewHeavyPillars).Count -gt 0) { $scorePublishable = $false }
    if ($overallPossible -le 0) {
        $scorePublishable = $false
        if ($scoredFindingCount -eq 0) {
            $scoreWithheldReasons.Add('No scored findings were eligible in this run.')
        }
    }

    $overallScoreValue = $null
    if ($scorePublishable -and $overallPossible -gt 0) {
        $overallScoreValue = [int][Math]::Round(($overallEarned / $overallPossible) * 100, 0)
    }

    $coverageState = if ($coverageIncomplete) { 'Incomplete' } elseif ($scoredFindingCount -eq 0) { 'NotAssessed' } else { 'Complete' }

    [pscustomobject]@{
        OverallScore             = $overallScoreValue
        ScorePublishable         = [bool]$scorePublishable
        CoverageIncomplete       = [bool]$coverageIncomplete
        CoverageState            = $coverageState
        Earned                   = [int][Math]::Round($overallEarned, 0)
        Possible                 = [int][Math]::Round($overallPossible, 0)
        PillarScores             = @($pillarScores | Sort-Object Pillar)
        CoverageWarnings         = @($coverageWarnings | Sort-Object -Unique)
        FailedEngines            = @($failedEngines)
        ManualReviewHeavyPillars = @($manualReviewHeavyPillars)
        ContractValidationFailed = [bool]$contractValidationFailed
        CoverageGapFindingIds    = @($coverageGapFindingIds)
        CoverageBlockingFindingIds = @($mandatoryCoverageBlockingFindingIds)
        CoverageBlockingFindingCount = [int]@($mandatoryCoverageBlockingFindingIds).Count
        ScoredFindingCount       = [int]$scoredFindingCount
        AdvisoryFindingCount     = [int]$advisoryFindingCount
        ManualReviewFindingCount = [int]$manualReviewFindingCount
        CoverageFindingCount     = [int]$coverageFindingCount
        InformationalFindingCount = [int]$informationalFindingCount
        ScoreWithheldReasons     = @(Get-UniqueTextArray -Items $scoreWithheldReasons)
        ScoringMode              = $scoringMode
    }
}

function ConvertTo-DelimitedText {
    [CmdletBinding()]
    param(
        [AllowNull()]$Value,
        [string]$Delimiter = '; '
    )

    $items = @(
        ConvertTo-PropertyObjectArray -InputObject $Value |
            Where-Object { $null -ne $_ -and -not [string]::IsNullOrWhiteSpace([string]$_) } |
            ForEach-Object { [string]$_ }
    )

    if (@($items).Count -eq 0) {
        return ''
    }

    return [string]::Join($Delimiter, @($items))
}

function ConvertTo-JsonText {
    [CmdletBinding()]
    param(
        [AllowNull()]$Value,
        [int]$Depth = 12
    )

    if ($null -eq $Value) {
        return ''
    }

    try {
        return ($Value | ConvertTo-Json -Depth $Depth -Compress)
    }
    catch {
        return [string]$Value
    }
}

function New-AssessmentWorkbookExportResult {
    [CmdletBinding()]
    param(
        [ValidateSet('Workbook', 'CsvFallback', 'NotAvailable', 'Failed')][string]$ExportMode = 'NotAvailable',
        [AllowNull()][string]$WorkbookPath = $null,
        [AllowNull()][string]$PrimaryPath = $null,
        [AllowNull()][string]$FallbackDirectory = $null,
        [AllowNull()][object[]]$CreatedFiles = @(),
        [AllowNull()][string]$SummaryPath = $null,
        [bool]$DependencyAvailable = $false,
        [bool]$Succeeded = $false,
        [string]$FailureMessage = ''
    )

    $normalizedCreatedFiles = @(
        ConvertTo-PropertyObjectArray -InputObject $CreatedFiles |
            Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } |
            ForEach-Object { [string]$_ } |
            Sort-Object -Unique
    )

    $resolvedPrimaryPath = $PrimaryPath
    if ([string]::IsNullOrWhiteSpace([string]$resolvedPrimaryPath)) {
        $resolvedPrimaryPath = if (-not [string]::IsNullOrWhiteSpace([string]$WorkbookPath)) {
            $WorkbookPath
        }
        elseif (-not [string]::IsNullOrWhiteSpace([string]$FallbackDirectory)) {
            $FallbackDirectory
        }
        else {
            $null
        }
    }

    [pscustomobject][ordered]@{
        ExportMode          = $ExportMode
        WorkbookPath        = $WorkbookPath
        PrimaryPath         = $resolvedPrimaryPath
        FallbackDirectory   = $FallbackDirectory
        CreatedFiles        = @($normalizedCreatedFiles)
        SummaryPath         = $SummaryPath
        DependencyAvailable = [bool]$DependencyAvailable
        Succeeded           = [bool]$Succeeded
        FailureMessage      = if ([string]::IsNullOrWhiteSpace($FailureMessage)) { '' } else { $FailureMessage }
    }
}

function New-AssessmentFindingSummary {
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()][object[]]$Findings = @()
    )

    $normalizedFindings = @(
        ConvertTo-PropertyObjectArray -InputObject $Findings |
            Where-Object { $null -ne $_ }
    )

    $counts = @{
        Scored         = 0
        Advisory       = 0
        ManualReview   = 0
        CoverageOnly   = 0
        Informational  = 0
    }

    foreach ($finding in @($normalizedFindings)) {
        $status = [string](Get-PropertyValue -Object $finding -Name 'Status')
        if ([string]::IsNullOrWhiteSpace($status)) {
            $status = 'Unknown'
        }

        $scoreEligibility = [string](Get-PropertyValue -Object $finding -Name 'ScoreEligibility')
        if ([string]::IsNullOrWhiteSpace($scoreEligibility)) {
            $scoreEligibility = Resolve-AssessmentScoreEligibility `
                -EvidenceQuality ([string](Get-PropertyValue -Object $finding -Name 'EvidenceQuality')) `
                -Status $status `
                -ManualReviewRequired:[bool](ConvertTo-BooleanFlag -Value (Get-PropertyValue -Object $finding -Name 'ManualReviewRequired') -Default $false) `
                -CoverageFailures (Get-PropertyValue -Object $finding -Name 'CoverageFailures') `
                -FindingType ([string](Get-PropertyValue -Object $finding -Name 'FindingType')) `
                -ScopeExcluded:[bool](ConvertTo-BooleanFlag -Value (Get-PropertyValue -Object $finding -Name 'ScopeExcluded') -Default $false)
        }

        if (-not $counts.ContainsKey($scoreEligibility)) {
            $scoreEligibility = 'Informational'
        }

        $counts[$scoreEligibility]++
    }

    [pscustomobject][ordered]@{
        TotalFindings             = @($normalizedFindings).Count
        ScoredFindingCount        = [int]$counts.Scored
        AdvisoryFindingCount      = [int]$counts.Advisory
        ManualReviewFindingCount  = [int]$counts.ManualReview
        CoverageFindingCount      = [int]$counts.CoverageOnly
        InformationalFindingCount = [int]$counts.Informational
    }
}

function New-AssessmentRunManifest {
    [CmdletBinding()]
    param(
        [int]$SchemaVersion = 1,
        [string]$AssessmentBuildVersion = '',
        [string]$GeneratedAtUtc = '',
        [string]$ExecutionMode = '',
        [string]$RunStatus = 'Initialized',
        [bool]$DeliverableReady = $false,
        [bool]$ScorePublishable = $false,
        [string]$ReadinessState = '',
        [bool]$ConsultantDraftReady = $false,
        [bool]$ClientDeliverableReady = $false,
        [string]$CoverageState = '',
        [bool]$CoverageIncomplete = $true,
        [AllowNull()][object[]]$ScoreWithheldReasons = @(),
        [AllowNull()][object[]]$ReadinessReasons = @(),
        [AllowNull()][object[]]$RunWarnings = @(),
        [AllowNull()][object[]]$RunErrors = @(),
        [AllowNull()][object[]]$RunFailures = @(),
        [AllowNull()][object[]]$CoverageFailures = @(),
        [AllowNull()][object[]]$FailedEngines = @(),
        [AllowNull()][object[]]$ExecutionFailureEngines = @(),
        [AllowNull()][object[]]$PartialEvidenceEngines = @(),
        [AllowNull()][object[]]$ManualReviewLimitedEngines = @(),
        [AllowNull()][object[]]$CoverageBlockingFindingIds = @(),
        [int]$CoverageBlockingFindingCount = 0,
        [AllowNull()][object[]]$EngineResults = @(),
        [AllowNull()][object[]]$AssessmentDependencies = @(),
        [AllowNull()]$WorkbookExportResult = $null,
        [AllowNull()]$HtmlExportResult = $null,
        [AllowEmptyCollection()][object[]]$Findings = @(),
        [AllowNull()]$FindingSummary = $null,
        [AllowNull()][object[]]$ManualReviewHeavyPillars = @(),
        [bool]$RemediationContentLoaded = $false,
        [string]$ParentHost = '',
        [string]$ParentPowerShellEdition = '',
        [string]$ParentPowerShellVersion = '',
        [string]$ChildRuntimeModel = '',
        [string]$RuntimeScratchPath = '',
        [bool]$ChildProcessArtifactsRetained = $false,
        [AllowNull()]$ConnectionResults = $null
    )

    $normalizedGeneratedAtUtc = if ([string]::IsNullOrWhiteSpace($GeneratedAtUtc)) {
        [System.DateTime]::UtcNow.ToString('o')
    }
    else {
        $GeneratedAtUtc
    }

    $resolvedParentPowerShellEdition = if ([string]::IsNullOrWhiteSpace($ParentPowerShellEdition)) {
        if ($PSVersionTable.PSEdition) { [string]$PSVersionTable.PSEdition } else { 'Desktop' }
    }
    else {
        $ParentPowerShellEdition
    }

    $resolvedParentPowerShellVersion = if ([string]::IsNullOrWhiteSpace($ParentPowerShellVersion)) {
        if ($PSVersionTable.PSVersion) { [string]$PSVersionTable.PSVersion } else { '' }
    }
    else {
        $ParentPowerShellVersion
    }

    $resolvedParentHost = if ([string]::IsNullOrWhiteSpace($ParentHost)) {
        $runtimeProductName = if ($resolvedParentPowerShellEdition -eq 'Desktop') { 'Windows PowerShell' } else { 'PowerShell' }
        if ([string]::IsNullOrWhiteSpace($resolvedParentPowerShellVersion)) {
            $runtimeProductName
        }
        else {
            '{0} {1} ({2})' -f $runtimeProductName, $resolvedParentPowerShellVersion, $resolvedParentPowerShellEdition
        }
    }
    else {
        $ParentHost
    }

    $normalizedWorkbookExportResult = if ($null -eq $WorkbookExportResult) {
        New-AssessmentWorkbookExportResult
    }
    else {
        New-AssessmentWorkbookExportResult `
            -ExportMode ([string](Get-PropertyValue -Object $WorkbookExportResult -Name 'ExportMode')) `
            -WorkbookPath ([string](Get-PropertyValue -Object $WorkbookExportResult -Name 'WorkbookPath')) `
            -PrimaryPath ([string](Get-PropertyValue -Object $WorkbookExportResult -Name 'PrimaryPath')) `
            -FallbackDirectory ([string](Get-PropertyValue -Object $WorkbookExportResult -Name 'FallbackDirectory')) `
            -CreatedFiles @(ConvertTo-PropertyObjectArray -InputObject (Get-PropertyValue -Object $WorkbookExportResult -Name 'CreatedFiles')) `
            -SummaryPath ([string](Get-PropertyValue -Object $WorkbookExportResult -Name 'SummaryPath')) `
            -DependencyAvailable ([bool](ConvertTo-BooleanFlag -Value (Get-PropertyValue -Object $WorkbookExportResult -Name 'DependencyAvailable') -Default $false)) `
            -Succeeded ([bool](ConvertTo-BooleanFlag -Value (Get-PropertyValue -Object $WorkbookExportResult -Name 'Succeeded') -Default $false)) `
            -FailureMessage ([string](Get-PropertyValue -Object $WorkbookExportResult -Name 'FailureMessage'))
    }

    $normalizedHtmlExportResult = [pscustomobject][ordered]@{
        Generated               = [bool](ConvertTo-BooleanFlag -Value (Get-PropertyValue -Object $HtmlExportResult -Name 'Generated') -Default $false)
        OutputPath              = [string](Get-PropertyValue -Object $HtmlExportResult -Name 'OutputPath')
        AllowHtmlDelivery       = [bool](ConvertTo-BooleanFlag -Value (Get-PropertyValue -Object $HtmlExportResult -Name 'AllowHtmlDelivery') -Default $false)
        DeliverableReady        = [bool](ConvertTo-BooleanFlag -Value (Get-PropertyValue -Object $HtmlExportResult -Name 'DeliverableReady') -Default $false)
        RenderSucceeded         = [bool](ConvertTo-BooleanFlag -Value (Get-PropertyValue -Object $HtmlExportResult -Name 'RenderSucceeded') -Default $false)
        RenderFailed            = [bool](ConvertTo-BooleanFlag -Value (Get-PropertyValue -Object $HtmlExportResult -Name 'RenderFailed') -Default $false)
        FailureMessage          = [string](Get-PropertyValue -Object $HtmlExportResult -Name 'FailureMessage')
        WatermarkedAsDiagnostic = [bool](ConvertTo-BooleanFlag -Value (Get-PropertyValue -Object $HtmlExportResult -Name 'WatermarkedAsDiagnostic') -Default $false)
    }

    $normalizedFindingSummary = if ($null -eq $FindingSummary) {
        New-AssessmentFindingSummary -Findings @($Findings)
    }
    else {
        [pscustomobject][ordered]@{
            TotalFindings             = [int](Get-PropertyValue -Object $FindingSummary -Name 'TotalFindings')
            ScoredFindingCount        = [int](Get-PropertyValue -Object $FindingSummary -Name 'ScoredFindingCount')
            AdvisoryFindingCount      = [int](Get-PropertyValue -Object $FindingSummary -Name 'AdvisoryFindingCount')
            ManualReviewFindingCount  = [int](Get-PropertyValue -Object $FindingSummary -Name 'ManualReviewFindingCount')
            CoverageFindingCount      = [int](Get-PropertyValue -Object $FindingSummary -Name 'CoverageFindingCount')
            InformationalFindingCount = [int](Get-PropertyValue -Object $FindingSummary -Name 'InformationalFindingCount')
        }
    }

    $normalizedCoverageState = $CoverageState
    if ([string]::IsNullOrWhiteSpace($normalizedCoverageState)) {
        if ($RunStatus -eq 'FailedExecution' -or @($CoverageFailures).Count -gt 0) {
            $normalizedCoverageState = 'Failed'
        }
        elseif ($CoverageIncomplete) {
            $normalizedCoverageState = 'Incomplete'
        }
        elseif ($normalizedFindingSummary.TotalFindings -gt 0) {
            $normalizedCoverageState = 'Complete'
        }
        else {
            $normalizedCoverageState = 'NotAssessed'
        }
    }

    $normalizedReadinessState = $ReadinessState
    if ([string]::IsNullOrWhiteSpace($normalizedReadinessState)) {
        if (-not $ScorePublishable -or @($CoverageFailures).Count -gt 0 -or $RunStatus -in @('FailedExecution', 'FailedCoverageGate')) {
            $normalizedReadinessState = 'InternalDiagnostic'
        }
        elseif ($ClientDeliverableReady -or $DeliverableReady) {
            $normalizedReadinessState = 'ClientDeliverable'
        }
        elseif ($ConsultantDraftReady) {
            $normalizedReadinessState = 'ConsultantDraft'
        }
        else {
            $normalizedReadinessState = 'InternalDiagnostic'
        }
    }

    $normalizedConsultantDraftReady = switch ($normalizedReadinessState) {
        'InternalDiagnostic' { $false; break }
        'ConsultantDraft' { $true; break }
        'ClientDeliverable' { $true; break }
        default {
            [bool](
                $ConsultantDraftReady -or
                $ClientDeliverableReady -or
                $DeliverableReady
            )
        }
    }
    $normalizedClientDeliverableReady = switch ($normalizedReadinessState) {
        'InternalDiagnostic' { $false; break }
        'ConsultantDraft' { $false; break }
        'ClientDeliverable' { $true; break }
        default {
            [bool](
                $ClientDeliverableReady -or
                $DeliverableReady
            )
        }
    }

    [pscustomobject][ordered]@{
        SchemaVersion                = [int]$SchemaVersion
        AssessmentBuildVersion       = $AssessmentBuildVersion
        GeneratedAtUtc               = $normalizedGeneratedAtUtc
        ExecutionMode                = $ExecutionMode
        RunStatus                    = $RunStatus
        DeliverableReady             = [bool]$DeliverableReady
        ScorePublishable             = [bool]$ScorePublishable
        ReadinessState               = $normalizedReadinessState
        ConsultantDraftReady         = [bool]$normalizedConsultantDraftReady
        ClientDeliverableReady       = [bool]$normalizedClientDeliverableReady
        CoverageState                = $normalizedCoverageState
        CoverageIncomplete           = [bool]$CoverageIncomplete
        ScoreWithheldReasons         = @(Get-UniqueTextArray -Items $ScoreWithheldReasons)
        ReadinessReasons             = @(Get-UniqueTextArray -Items $ReadinessReasons)
        RunWarnings                  = @(Get-UniqueTextArray -Items $RunWarnings)
        RunErrors                    = @(Get-UniqueTextArray -Items $RunErrors)
        RunFailures                  = @(ConvertTo-PropertyObjectArray -InputObject $RunFailures | Where-Object { $null -ne $_ })
        CoverageFailures             = @(ConvertTo-PropertyObjectArray -InputObject $CoverageFailures | Where-Object { $null -ne $_ })
        FailedEngines                = @(Get-UniqueTextArray -Items $FailedEngines)
        ExecutionFailureEngines      = @(Get-UniqueTextArray -Items $ExecutionFailureEngines)
        PartialEvidenceEngines       = @(Get-UniqueTextArray -Items $PartialEvidenceEngines)
        ManualReviewLimitedEngines   = @(Get-UniqueTextArray -Items $ManualReviewLimitedEngines)
        CoverageBlockingFindingIds   = @(Get-UniqueTextArray -Items $CoverageBlockingFindingIds)
        CoverageBlockingFindingCount = [int]$CoverageBlockingFindingCount
        EngineResults                = @(ConvertTo-PropertyObjectArray -InputObject $EngineResults | Where-Object { $null -ne $_ })
        AssessmentDependencies       = @(ConvertTo-PropertyObjectArray -InputObject $AssessmentDependencies | Where-Object { $null -ne $_ })
        WorkbookExportResult         = $normalizedWorkbookExportResult
        HtmlExportResult             = $normalizedHtmlExportResult
        FindingSummary               = $normalizedFindingSummary
        ManualReviewHeavyPillars     = @(Get-UniqueTextArray -Items $ManualReviewHeavyPillars)
        RemediationContentLoaded     = [bool]$RemediationContentLoaded
        ParentHost                   = $resolvedParentHost
        ParentPowerShellEdition      = $resolvedParentPowerShellEdition
        ParentPowerShellVersion      = $resolvedParentPowerShellVersion
        ChildRuntimeModel            = $ChildRuntimeModel
        RuntimeScratchPath           = if ([string]::IsNullOrWhiteSpace($RuntimeScratchPath)) { '' } else { $RuntimeScratchPath }
        ChildProcessArtifactsRetained = [bool]$ChildProcessArtifactsRetained
        ConnectionResults            = if ($null -eq $ConnectionResults) { [pscustomobject]@{} } else { $ConnectionResults }
        WorkbookExportMode           = [string]$normalizedWorkbookExportResult.ExportMode
        HtmlReportGenerated          = [bool]$normalizedHtmlExportResult.Generated
    }
}

function Get-WorkbookPrimarySection {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Finding
    )

    $id = [string](Get-PropertyValue -Object $Finding -Name 'Id')
    $category = [string](Get-PropertyValue -Object $Finding -Name 'Category')
    $source = [string](Get-PropertyValue -Object $Finding -Name 'Source')
    $pillar = [string](Get-PropertyValue -Object $Finding -Name 'ZeroTrustPillar')

    if ($source -eq 'EXO' -or $id -like 'EXO-*' -or $category -eq 'Email Security') {
        return 'Exchange Online'
    }

    if ($source -eq 'SPO' -or $id -like 'SPO-*') {
        return 'SharePoint Online'
    }

    if ($source -eq 'Teams' -or $id -like 'TEAMS-*' -or $category -eq 'Collaboration Security') {
        return 'Teams'
    }

    if ($source -eq 'Defender' -or $id -like 'DEF-*' -or $category -eq 'Threat Protection') {
        return 'Defender for Office 365'
    }

    if ($category -eq 'Application Governance' -or $source -eq 'Apps' -or $pillar -eq 'Applications' -or $id -like 'APP-*') {
        return 'Applications'
    }

    if ($source -eq 'Infra' -or $category -in @('Infrastructure', 'Hybrid Identity') -or $pillar -eq 'Infrastructure' -or $id -like 'INFRA-*') {
        return 'Infrastructure'
    }

    if ($category -in @('Conditional Access', 'Privileged Access', 'Tenant Hygiene', 'Authentication Methods', 'Device Security', 'Network Security') -or
        $source -in @('CAP', 'Roles') -or
        $pillar -in @('Devices', 'Network')) {
        return 'Other'
    }

    return 'Other'
}

function Test-IsWorkbookCoverageGapFinding {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Finding
    )

    return (Test-IsAssessmentCoverageGapFinding -Finding $Finding)
}

function New-WorkbookFindingRow {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Finding,
        [Parameter(Mandatory)][hashtable]$RemediationMap
    )

    $remediationKey = [string](Get-PropertyValue -Object $Finding -Name 'RemediationKey')
    $remediation = Get-RemediationContent -RemediationMap $RemediationMap -RemediationKey $remediationKey

    [pscustomobject]@{
        SchemaVersion       = [int](Get-PropertyValue -Object $Finding -Name 'SchemaVersion')
        Id                  = [string](Get-PropertyValue -Object $Finding -Name 'Id')
        Title               = [string](Get-PropertyValue -Object $Finding -Name 'Title')
        Severity            = [string](Get-PropertyValue -Object $Finding -Name 'Severity')
        Status              = [string](Get-PropertyValue -Object $Finding -Name 'Status')
        Category            = [string](Get-PropertyValue -Object $Finding -Name 'Category')
        Source              = [string](Get-PropertyValue -Object $Finding -Name 'Source')
        ZeroTrustPillar     = [string](Get-PropertyValue -Object $Finding -Name 'ZeroTrustPillar')
        ZeroTrustPrinciple  = [string](Get-PropertyValue -Object $Finding -Name 'ZeroTrustPrinciple')
        ScoreWeight         = [int](Get-PropertyValue -Object $Finding -Name 'ScoreWeight')
        ScoreEligibility    = [string](Get-PropertyValue -Object $Finding -Name 'ScoreEligibility')
        FindingType         = [string](Get-PropertyValue -Object $Finding -Name 'FindingType')
        CoverageState       = [string](Get-PropertyValue -Object $Finding -Name 'CoverageState')
        EvidenceState       = [string](Get-PropertyValue -Object $Finding -Name 'EvidenceState')
        EvidenceQuality     = [string](Get-PropertyValue -Object $Finding -Name 'EvidenceQuality')
        ManualReviewRequired = [string](Get-PropertyValue -Object $Finding -Name 'ManualReviewRequired')
        ManualReviewNote    = [string](Get-PropertyValue -Object $Finding -Name 'ManualReviewNote')
        CollectionTimestampUtc = [string](Get-PropertyValue -Object $Finding -Name 'CollectionTimestampUtc')
        ObjectIdentifiers   = ConvertTo-DelimitedText -Value (Get-PropertyValue -Object $Finding -Name 'ObjectIdentifiers')
        CollectionWarnings  = ConvertTo-DelimitedText -Value (Get-PropertyValue -Object $Finding -Name 'CollectionWarnings')
        CoverageFailures    = ConvertTo-DelimitedText -Value (Get-PropertyValue -Object $Finding -Name 'CoverageFailures')
        AffectedObjects     = ConvertTo-DelimitedText -Value (Get-PropertyValue -Object $Finding -Name 'AffectedObjects')
        WhyItMatters        = [string](Get-PropertyValue -Object $Finding -Name 'WhyItMatters')
        RemediationKey      = $remediationKey
        OwnerHint           = [string](Get-PropertyValue -Object $remediation -Name 'OwnerHint')
        What                = [string](Get-PropertyValue -Object $remediation -Name 'What')
        Why                 = [string](Get-PropertyValue -Object $remediation -Name 'Why')
        How                 = ConvertTo-DelimitedText -Value (Get-PropertyValue -Object $remediation -Name 'How')
        Validate            = ConvertTo-DelimitedText -Value (Get-PropertyValue -Object $remediation -Name 'Validate')
        References          = ConvertTo-DelimitedText -Value (Get-PropertyValue -Object $remediation -Name 'References')
        TechnicalEvidenceJson = ConvertTo-JsonText -Value (Get-PropertyValue -Object $Finding -Name 'Evidence')
    }
}

function New-WorkbookSummaryRows {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Findings,
        [AllowNull()]$ScoreSummary = $null,
        [AllowNull()]$Context = $null
    )

    $normalizedFindings = @(
        ConvertTo-PropertyObjectArray -InputObject $Findings |
            Where-Object { $null -ne $_ }
    )

    if ($null -eq $ScoreSummary) {
        $ScoreSummary = Get-PostureScore -Findings @($normalizedFindings)
    }

    $rows = New-Object System.Collections.ArrayList
    $tenantName = [string](Get-PropertyValue -Object $Context -Name 'TenantName')
    $tenantId = [string](Get-PropertyValue -Object $Context -Name 'TenantId')
    $primaryDomain = [string](Get-PropertyValue -Object $Context -Name 'TenantPrimaryDomain')
    $createdAtUtc = Get-PropertyValue -Object $Context -Name 'CreatedAtUtc'
    if ($null -eq $createdAtUtc) {
        $createdAtUtc = [datetime]::UtcNow
    }

    $findingSummary = New-AssessmentFindingSummary -Findings @($normalizedFindings)
    $failCount = @($normalizedFindings | Where-Object { [string](Get-PropertyValue -Object $_ -Name 'Status') -eq 'Failed' }).Count
    $reviewCount = @($normalizedFindings | Where-Object { [string](Get-PropertyValue -Object $_ -Name 'Status') -eq 'Review' }).Count
    $passCount = @($normalizedFindings | Where-Object { [string](Get-PropertyValue -Object $_ -Name 'Status') -eq 'Passed' }).Count
    $errorCount = @($normalizedFindings | Where-Object { [string](Get-PropertyValue -Object $_ -Name 'Status') -eq 'Error' }).Count
    $scorePublishable = [bool](ConvertTo-BooleanFlag -Value (Get-PropertyValue -Object $ScoreSummary -Name 'ScorePublishable') -Default $true)
    $coverageIncomplete = [bool](ConvertTo-BooleanFlag -Value (Get-PropertyValue -Object $ScoreSummary -Name 'CoverageIncomplete') -Default $false)
    $scoredFindingCount = [int](Get-PropertyValue -Object $findingSummary -Name 'ScoredFindingCount')
    $advisoryFindingCount = [int](Get-PropertyValue -Object $findingSummary -Name 'AdvisoryFindingCount')
    $manualReviewFindingCount = [int](Get-PropertyValue -Object $findingSummary -Name 'ManualReviewFindingCount')
    $coverageFindingCount = [int](Get-PropertyValue -Object $findingSummary -Name 'CoverageFindingCount')
    $informationalFindingCount = [int](Get-PropertyValue -Object $findingSummary -Name 'InformationalFindingCount')

    $addRow = {
        param(
            [string]$Section,
            [string]$Metric,
            [AllowNull()]$Value
        )

        [void]$rows.Add([pscustomobject]@{
            Section = $Section
            Metric  = $Metric
            Value   = [string]$Value
        })
    }

    & $addRow 'Tenant' 'Tenant Name' $tenantName
    & $addRow 'Tenant' 'Tenant ID' $tenantId
    & $addRow 'Tenant' 'Primary Domain' $primaryDomain
    & $addRow 'Tenant' 'Generated At UTC' ([datetime]$createdAtUtc).ToString('u')
    & $addRow 'Score' 'Score Publishable' $(if ($scorePublishable) { 'Yes' } else { 'No - withheld' })
    & $addRow 'Score' 'Overall Score' $(if (-not $scorePublishable) { 'Withheld due to failed coverage gate' } elseif ([int](Get-PropertyValue -Object $ScoreSummary -Name 'Possible') -gt 0) { "{0} / 100" -f [string](Get-PropertyValue -Object $ScoreSummary -Name 'OverallScore') } else { 'Not assessed in this run' })
    & $addRow 'Score' 'Earned / Possible' ("{0} / {1}" -f [string](Get-PropertyValue -Object $ScoreSummary -Name 'Earned'), [string](Get-PropertyValue -Object $ScoreSummary -Name 'Possible'))
    & $addRow 'Coverage' 'Coverage Incomplete' $(if ($coverageIncomplete) { 'Yes' } else { 'No' })
    & $addRow 'Counts' 'Scored Findings' $scoredFindingCount
    & $addRow 'Counts' 'Advisory Findings' $advisoryFindingCount
    & $addRow 'Counts' 'Manual Review Findings' $manualReviewFindingCount
    & $addRow 'Counts' 'Coverage Findings' $coverageFindingCount
    & $addRow 'Counts' 'Informational Findings' $informationalFindingCount
    & $addRow 'Counts' 'Failed' $failCount
    & $addRow 'Counts' 'Review' $reviewCount
    & $addRow 'Counts' 'Passed' $passCount
    & $addRow 'Counts' 'Error' $errorCount

    foreach ($pillarScore in @((Get-PropertyValue -Object $ScoreSummary -Name 'PillarScores'))) {
        $coverageStatus = [string](Get-PropertyValue -Object $pillarScore -Name 'CoverageStatus')
        if ([string]::IsNullOrWhiteSpace($coverageStatus)) {
            $coverageStatus = 'Assessed'
        }

        & $addRow 'Pillar Scores' `
            ([string](Get-PropertyValue -Object $pillarScore -Name 'Pillar')) `
            ("Score={0}; Earned={1}; Possible={2}; Coverage={3}" -f `
                [string](Get-PropertyValue -Object $pillarScore -Name 'Score'), `
                [string](Get-PropertyValue -Object $pillarScore -Name 'Earned'), `
                [string](Get-PropertyValue -Object $pillarScore -Name 'Possible'), `
                $coverageStatus)
    }

    foreach ($coverageWarning in @((Get-PropertyValue -Object $ScoreSummary -Name 'CoverageWarnings'))) {
        if (-not [string]::IsNullOrWhiteSpace([string]$coverageWarning)) {
            & $addRow 'Coverage' 'Coverage Warning' ([string]$coverageWarning)
        }
    }

    foreach ($failedEngine in @((Get-PropertyValue -Object $ScoreSummary -Name 'FailedEngines'))) {
        if (-not [string]::IsNullOrWhiteSpace([string]$failedEngine)) {
            & $addRow 'Coverage' 'Failed Engine' ([string]$failedEngine)
        }
    }

    foreach ($withheldReason in @((Get-PropertyValue -Object $ScoreSummary -Name 'ScoreWithheldReasons'))) {
        if (-not [string]::IsNullOrWhiteSpace([string]$withheldReason)) {
            & $addRow 'Coverage' 'Withheld Reason' ([string]$withheldReason)
        }
    }

    foreach ($group in @($normalizedFindings | Group-Object -Property Category | Sort-Object Name)) {
        $categoryName = if ([string]::IsNullOrWhiteSpace([string]$group.Name)) { 'Uncategorized' } else { [string]$group.Name }
        $failed = @($group.Group | Where-Object { [string](Get-PropertyValue -Object $_ -Name 'Status') -eq 'Failed' }).Count
        $review = @($group.Group | Where-Object { [string](Get-PropertyValue -Object $_ -Name 'Status') -eq 'Review' }).Count
        $passed = @($group.Group | Where-Object { [string](Get-PropertyValue -Object $_ -Name 'Status') -eq 'Passed' }).Count
        $errors = @($group.Group | Where-Object { [string](Get-PropertyValue -Object $_ -Name 'Status') -eq 'Error' }).Count
        & $addRow 'Category Counts' $categoryName ("Total={0}; Failed={1}; Review={2}; Passed={3}; Error={4}" -f @($group.Group).Count, $failed, $review, $passed, $errors)
    }

    return @($rows.ToArray())
}

function Set-WorkbookCellStyle {
    [CmdletBinding()]
    param(
        [AllowNull()]$Cell,
        [string]$Value,
        [ValidateSet('Severity', 'Status')][string]$Kind
    )

    if ($null -eq $Cell -or [string]::IsNullOrWhiteSpace($Value)) {
        return
    }

    $backgroundHex = ''
    $foregroundHex = ''

    switch ($Kind) {
        'Severity' {
            switch ($Value) {
                'Critical' { $backgroundHex = '#F5E8FF'; $foregroundHex = '#7C3F99' }
                'High' { $backgroundHex = '#FDECEC'; $foregroundHex = '#B42318' }
                'Medium' { $backgroundHex = '#FFF4E5'; $foregroundHex = '#B45309' }
                'Low' { $backgroundHex = '#ECFDF3'; $foregroundHex = '#166534' }
                'Informational' { $backgroundHex = '#F1F5F9'; $foregroundHex = '#475569' }
            }
        }
        'Status' {
            switch ($Value) {
                'Failed' { $backgroundHex = '#FDECEC'; $foregroundHex = '#B42318' }
                'Review' { $backgroundHex = '#FFF4E5'; $foregroundHex = '#B45309' }
                'Passed' { $backgroundHex = '#ECFDF3'; $foregroundHex = '#166534' }
                'Error' { $backgroundHex = '#F5E8FF'; $foregroundHex = '#7C3F99' }
                'NotApplicable' { $backgroundHex = '#F1F5F9'; $foregroundHex = '#475569' }
            }
        }
    }

    if ([string]::IsNullOrWhiteSpace($backgroundHex) -or [string]::IsNullOrWhiteSpace($foregroundHex)) {
        return
    }

    $Cell.Style.Fill.PatternType = [OfficeOpenXml.Style.ExcelFillStyle]::Solid
    $Cell.Style.Fill.BackgroundColor.SetColor([System.Drawing.ColorTranslator]::FromHtml($backgroundHex))
    $Cell.Style.Font.Color.SetColor([System.Drawing.ColorTranslator]::FromHtml($foregroundHex))
    $Cell.Style.Font.Bold = $true
}

function Export-AssessmentToWorkbook {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Findings,
        [Parameter(Mandatory)][hashtable]$RemediationMap,
        [Parameter(Mandatory)][string]$OutputPath,
        [AllowNull()]$ScoreSummary = $null,
        [AllowNull()]$Context = $null
    )

    $normalizedFindings = @(
        ConvertTo-PropertyObjectArray -InputObject $Findings |
            Where-Object { $null -ne $_ }
    )

    if ($null -eq $ScoreSummary) {
        $ScoreSummary = Get-PostureScore -Findings @($normalizedFindings)
    }

    $findingRows = @(
        foreach ($finding in @($normalizedFindings)) {
            [pscustomobject]@{
                PrimarySection = Get-WorkbookPrimarySection -Finding $finding
                CoverageGap    = Test-IsWorkbookCoverageGapFinding -Finding $finding
                ManualReview   = ([string](Get-PropertyValue -Object $finding -Name 'ScoreEligibility') -eq 'ManualReview')
                Row            = New-WorkbookFindingRow -Finding $finding -RemediationMap $RemediationMap
            }
        }
    )

    $sheetOrder = @(
        'Summary',
        'Run Metadata',
        'Coverage',
        'Warnings',
        'Applications',
        'Exchange Online',
        'SharePoint Online',
        'Teams',
        'Defender for Office 365',
        'Infrastructure',
        'Other',
        'Raw Findings'
    )
    $coverageRows = @($findingRows | Where-Object { $_.CoverageGap } | ForEach-Object { $_.Row })
    $scoreWarningValues = @(
        (ConvertTo-PropertyObjectArray -InputObject (Get-PropertyValue -Object $ScoreSummary -Name 'CoverageWarnings')) +
        (ConvertTo-PropertyObjectArray -InputObject (Get-PropertyValue -Object $ScoreSummary -Name 'ScoreWithheldReasons'))
    )
    $warningRows = @(
        foreach ($warning in @($scoreWarningValues)) {
            if ([string]::IsNullOrWhiteSpace([string]$warning)) { continue }
            [pscustomobject]@{
                WarningType = 'Run Warning'
                Message     = [string]$warning
            }
        }
    )
    $runMetadataRows = @(
        [pscustomobject]@{ Metric = 'TenantName'; Value = [string](Get-PropertyValue -Object $Context -Name 'TenantName') },
        [pscustomobject]@{ Metric = 'TenantId'; Value = [string](Get-PropertyValue -Object $Context -Name 'TenantId') },
        [pscustomobject]@{ Metric = 'PrimaryDomain'; Value = [string](Get-PropertyValue -Object $Context -Name 'TenantPrimaryDomain') },
        [pscustomobject]@{ Metric = 'CreatedAtUtc'; Value = [string](Get-PropertyValue -Object $Context -Name 'CreatedAtUtc') },
        [pscustomobject]@{ Metric = 'ExecutionMode'; Value = [string](Get-PropertyValue -Object $Context -Name 'ExecutionMode') },
        [pscustomobject]@{ Metric = 'ScoringMode'; Value = [string](Get-PropertyValue -Object $ScoreSummary -Name 'ScoringMode') },
        [pscustomobject]@{ Metric = 'CoverageState'; Value = [string](Get-PropertyValue -Object $ScoreSummary -Name 'CoverageState') },
        [pscustomobject]@{ Metric = 'ScorePublishable'; Value = [string](Get-PropertyValue -Object $ScoreSummary -Name 'ScorePublishable') }
    )
    $sheetData = [ordered]@{
        'Summary'            = @(New-WorkbookSummaryRows -Findings @($normalizedFindings) -ScoreSummary $ScoreSummary -Context $Context)
        'Run Metadata'       = @($runMetadataRows)
        'Coverage'           = @($coverageRows)
        'Warnings'           = @($warningRows)
        'Applications'       = @($findingRows | Where-Object { $_.PrimarySection -eq 'Applications' } | ForEach-Object { $_.Row })
        'Exchange Online'    = @($findingRows | Where-Object { $_.PrimarySection -eq 'Exchange Online' } | ForEach-Object { $_.Row })
        'SharePoint Online'  = @($findingRows | Where-Object { $_.PrimarySection -eq 'SharePoint Online' } | ForEach-Object { $_.Row })
        'Teams'              = @($findingRows | Where-Object { $_.PrimarySection -eq 'Teams' } | ForEach-Object { $_.Row })
        'Defender for Office 365' = @($findingRows | Where-Object { $_.PrimarySection -eq 'Defender for Office 365' } | ForEach-Object { $_.Row })
        'Infrastructure'     = @($findingRows | Where-Object { $_.PrimarySection -eq 'Infrastructure' } | ForEach-Object { $_.Row })
        'Other'              = @($findingRows | Where-Object { $_.PrimarySection -eq 'Other' } | ForEach-Object { $_.Row })
        'Raw Findings'       = @($findingRows | ForEach-Object { $_.Row })
    }

    $fileNameMap = [ordered]@{
        'Summary'            = 'Summary.csv'
        'Run Metadata'       = 'RunMetadata.csv'
        'Coverage'           = 'Coverage.csv'
        'Warnings'           = 'Warnings.csv'
        'Applications'       = 'Applications.csv'
        'Exchange Online'    = 'ExchangeOnline.csv'
        'SharePoint Online'  = 'SharePointOnline.csv'
        'Teams'              = 'Teams.csv'
        'Defender for Office 365' = 'DefenderForOffice365.csv'
        'Infrastructure'     = 'Infrastructure.csv'
        'Other'              = 'Other.csv'
        'Raw Findings'       = 'RawFindings.csv'
    }

    $writeCsvFallback = {
        $outputDirectory = Split-Path -Parent $OutputPath
        if ([string]::IsNullOrWhiteSpace($outputDirectory)) {
            $outputDirectory = (Get-Location).Path
        }

        if (-not (Test-Path -Path $outputDirectory)) {
            New-Item -Path $outputDirectory -ItemType Directory -Force | Out-Null
        }

        $fallbackDirectory = Join-Path $outputDirectory ("{0}-CsvFallback" -f [System.IO.Path]::GetFileNameWithoutExtension($OutputPath))
        if (-not (Test-Path -Path $fallbackDirectory)) {
            New-Item -Path $fallbackDirectory -ItemType Directory -Force | Out-Null
        }

        $createdFiles = New-Object System.Collections.Generic.List[string]
        foreach ($sheetName in @($sheetOrder)) {
            $rows = @($sheetData[$sheetName])
            if (@($rows).Count -eq 0) {
                $rows = @([pscustomobject]@{ Note = 'No rows for this export section.' })
            }

            $csvPath = Join-Path $fallbackDirectory $fileNameMap[$sheetName]
            $rows | Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8 -Force
            [void]$createdFiles.Add($csvPath)
        }

        return [pscustomobject]@{
            ExportMode         = 'CsvFallback'
            WorkbookPath       = $null
            PrimaryPath        = $fallbackDirectory
            FallbackDirectory  = $fallbackDirectory
            CreatedFiles       = @($createdFiles.ToArray())
            SummaryPath        = Join-Path $fallbackDirectory $fileNameMap['Summary']
            DependencyAvailable = $false
        } | ForEach-Object {
            New-AssessmentWorkbookExportResult `
                -ExportMode ([string](Get-PropertyValue -Object $_ -Name 'ExportMode')) `
                -WorkbookPath ([string](Get-PropertyValue -Object $_ -Name 'WorkbookPath')) `
                -PrimaryPath ([string](Get-PropertyValue -Object $_ -Name 'PrimaryPath')) `
                -FallbackDirectory ([string](Get-PropertyValue -Object $_ -Name 'FallbackDirectory')) `
                -CreatedFiles @(ConvertTo-PropertyObjectArray -InputObject (Get-PropertyValue -Object $_ -Name 'CreatedFiles')) `
                -SummaryPath ([string](Get-PropertyValue -Object $_ -Name 'SummaryPath')) `
                -DependencyAvailable ([bool](ConvertTo-BooleanFlag -Value (Get-PropertyValue -Object $_ -Name 'DependencyAvailable') -Default $false)) `
                -Succeeded $true `
                -FailureMessage ''
        }
    }

    $importExcelModule = Get-Module -ListAvailable -Name 'ImportExcel' |
        Sort-Object Version -Descending |
        Select-Object -First 1

    if ($null -eq $importExcelModule) {
        Write-Warning 'ImportExcel module is not installed. Workbook export will fall back to per-sheet CSV files.'
        return (& $writeCsvFallback)
    }

    try {
        Import-Module $importExcelModule -Force -ErrorAction Stop | Out-Null
    }
    catch {
        Write-Warning ("ImportExcel module could not be loaded. Workbook export will fall back to per-sheet CSV files. {0}" -f $_.Exception.Message)
        $fallbackResult = & $writeCsvFallback
        $fallbackResult.FailureMessage = $_.Exception.Message
        return $fallbackResult
    }

    if (-not (Get-Command -Name 'Export-Excel' -ErrorAction SilentlyContinue)) {
        Write-Warning 'ImportExcel commands are unavailable after module import. Workbook export will fall back to per-sheet CSV files.'
        $fallbackResult = & $writeCsvFallback
        $fallbackResult.FailureMessage = 'ImportExcel commands are unavailable after module import.'
        return $fallbackResult
    }

    try {
        $outputDirectory = Split-Path -Parent $OutputPath
        if ([string]::IsNullOrWhiteSpace($outputDirectory)) {
            $outputDirectory = (Get-Location).Path
        }

        if (-not (Test-Path -Path $outputDirectory)) {
            New-Item -Path $outputDirectory -ItemType Directory -Force | Out-Null
        }

        if (Test-Path -Path $OutputPath -PathType Leaf) {
            Remove-Item -Path $OutputPath -Force -ErrorAction Stop
        }

        $firstSheet = $true
        foreach ($sheetName in @($sheetOrder)) {
            $rows = @($sheetData[$sheetName])
            if (@($rows).Count -eq 0) {
                $rows = @([pscustomobject]@{ Note = 'No rows for this export section.' })
            }

            $exportParams = @{
                Path          = $OutputPath
                WorksheetName = $sheetName
                AutoSize      = $true
                AutoFilter    = $true
                FreezeTopRow  = $true
                BoldTopRow    = $true
                TableStyle    = 'Medium2'
                TableName     = ('Assessment{0}' -f (($sheetName -replace '[^A-Za-z0-9]', '')))
            }
            if (-not $firstSheet) {
                $exportParams.Append = $true
            }

            $rows | Export-Excel @exportParams
            $firstSheet = $false
        }

        $openExcelPackage = Get-Command -Name 'Open-ExcelPackage' -ErrorAction SilentlyContinue
        $closeExcelPackage = Get-Command -Name 'Close-ExcelPackage' -ErrorAction SilentlyContinue
        if ($openExcelPackage -and $closeExcelPackage) {
            try {
                $excelPackage = Open-ExcelPackage -Path $OutputPath
                foreach ($sheetName in @($sheetOrder)) {
                    if ($sheetName -eq 'Summary') {
                        continue
                    }

                    $worksheet = $excelPackage.Workbook.Worksheets[$sheetName]
                    if ($null -eq $worksheet -or $null -eq $worksheet.Dimension) {
                        continue
                    }

                    $lastRow = $worksheet.Dimension.End.Row
                    $severityCol = $null
                    $statusCol   = $null
                    for ($col = 1; $col -le $worksheet.Dimension.End.Column; $col++) {
                        $header = [string]$worksheet.Cells[1, $col].Text
                        if ($header -eq 'Severity') { $severityCol = $col }
                        if ($header -eq 'Status')   { $statusCol   = $col }
                    }

                    for ($row = 2; $row -le $lastRow; $row++) {
                        if ($null -ne $severityCol) {
                            Set-WorkbookCellStyle -Cell $worksheet.Cells[$row, $severityCol] -Value ([string]$worksheet.Cells[$row, $severityCol].Text) -Kind 'Severity'
                        }
                        if ($null -ne $statusCol) {
                            Set-WorkbookCellStyle -Cell $worksheet.Cells[$row, $statusCol] -Value ([string]$worksheet.Cells[$row, $statusCol].Text) -Kind 'Status'
                        }
                    }
                }

                Close-ExcelPackage $excelPackage
            }
            catch {
                Write-Warning ("Workbook created, but workbook styling could not be completed cleanly. {0}" -f $_.Exception.Message)
            }
        }

        return (New-AssessmentWorkbookExportResult `
            -ExportMode 'Workbook' `
            -WorkbookPath $OutputPath `
            -PrimaryPath $OutputPath `
            -FallbackDirectory $null `
            -CreatedFiles @($OutputPath) `
            -SummaryPath $null `
            -DependencyAvailable $true `
            -Succeeded $true `
            -FailureMessage '')
    }
    catch {
        Write-Warning ("Workbook export failed. Falling back to per-sheet CSV files. {0}" -f $_.Exception.Message)
        $fallbackResult = & $writeCsvFallback
        $fallbackResult.FailureMessage = $_.Exception.Message
        return $fallbackResult
    }
}

function Compare-AssessmentBaseline {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object[]]$CurrentFindings,
        [Parameter(Mandatory)][object[]]$BaselineFindings
    )

    $currentMap = @{}
    foreach ($finding in @($CurrentFindings)) {
        $id = [string](Get-PropertyValue -Object $finding -Name 'Id')
        if ([string]::IsNullOrWhiteSpace($id) -or $currentMap.ContainsKey($id)) {
            continue
        }

        $currentMap[$id] = $finding
    }

    $baselineMap = @{}
    foreach ($finding in @($BaselineFindings)) {
        $id = [string](Get-PropertyValue -Object $finding -Name 'Id')
        if ([string]::IsNullOrWhiteSpace($id) -or $baselineMap.ContainsKey($id)) {
            continue
        }

        $baselineMap[$id] = $finding
    }

    $sharedIds = @($currentMap.Keys | Where-Object { $baselineMap.ContainsKey($_) } | Sort-Object)

    $newFindings = @(
        $currentMap.Keys |
            Where-Object { -not $baselineMap.ContainsKey($_) } |
            Sort-Object |
            ForEach-Object { $currentMap[$_] }
    )

    $resolvedFindings = @(
        $baselineMap.Keys |
            Where-Object { -not $currentMap.ContainsKey($_) } |
            Sort-Object |
            ForEach-Object { $baselineMap[$_] }
    )

    $statusChanged = @(
        foreach ($id in $sharedIds) {
            $currentFinding = $currentMap[$id]
            $baselineFinding = $baselineMap[$id]
            if ([string]$currentFinding.Status -eq [string]$baselineFinding.Status) {
                continue
            }

            [pscustomobject]@{
                Id             = $id
                Title          = [string]$currentFinding.Title
                BaselineStatus = [string]$baselineFinding.Status
                CurrentStatus  = [string]$currentFinding.Status
                Severity       = [string]$currentFinding.Severity
            }
        }
    )

    $severityChanged = @(
        foreach ($id in $sharedIds) {
            $currentFinding = $currentMap[$id]
            $baselineFinding = $baselineMap[$id]
            if ([string]$currentFinding.Severity -eq [string]$baselineFinding.Severity) {
                continue
            }

            [pscustomobject]@{
                Id               = $id
                Title            = [string]$currentFinding.Title
                BaselineSeverity = [string]$baselineFinding.Severity
                CurrentSeverity  = [string]$currentFinding.Severity
                Status           = [string]$currentFinding.Status
            }
        }
    )

    $currentScore = Get-PostureScore -Findings @($CurrentFindings)
    $baselineScore = Get-PostureScore -Findings @($BaselineFindings)
    $currentPillarMap = @{}
    foreach ($pillarScore in @($currentScore.PillarScores)) {
        $currentPillarMap[[string]$pillarScore.Pillar] = $pillarScore
    }

    $baselinePillarMap = @{}
    foreach ($pillarScore in @($baselineScore.PillarScores)) {
        $baselinePillarMap[[string]$pillarScore.Pillar] = $pillarScore
    }

    $allPillars = @(
        @($currentPillarMap.Keys) +
        @($baselinePillarMap.Keys) |
            Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } |
            Sort-Object -Unique
    )

    $scoreDeltaByPillar = @(
        foreach ($pillar in $allPillars) {
            $currentPillar = if ($currentPillarMap.ContainsKey($pillar)) {
                $currentPillarMap[$pillar]
            }
            else {
                [pscustomobject]@{ Pillar = $pillar; Score = 0; Earned = 0; Possible = 0 }
            }

            $baselinePillar = if ($baselinePillarMap.ContainsKey($pillar)) {
                $baselinePillarMap[$pillar]
            }
            else {
                [pscustomobject]@{ Pillar = $pillar; Score = 0; Earned = 0; Possible = 0 }
            }

            [pscustomobject]@{
                Pillar           = $pillar
                BaselineScore    = if ($null -ne $baselinePillar.Score) { [int]$baselinePillar.Score } else { 0 }
                CurrentScore     = if ($null -ne $currentPillar.Score) { [int]$currentPillar.Score } else { 0 }
                Delta            = ((if ($null -ne $currentPillar.Score) { [int]$currentPillar.Score } else { 0 }) - (if ($null -ne $baselinePillar.Score) { [int]$baselinePillar.Score } else { 0 }))
                BaselineEarned   = [int]$baselinePillar.Earned
                BaselinePossible = [int]$baselinePillar.Possible
                CurrentEarned    = [int]$currentPillar.Earned
                CurrentPossible  = [int]$currentPillar.Possible
            }
        }
    )

    [pscustomobject]@{
        NewFindings        = @($newFindings)
        ResolvedFindings   = @($resolvedFindings)
        StatusChanged      = @($statusChanged)
        SeverityChanged    = @($severityChanged)
        ScoreDeltaByPillar = @($scoreDeltaByPillar)
    }
}

Export-ModuleMember -Function `
    New-AssessmentFinding, `
    New-AssessmentEvidenceMetadata, `
    Set-AssessmentFindingMetadata, `
    Resolve-AssessmentScoreEligibility, `
    New-AssessmentWorkbookExportResult, `
    New-AssessmentFindingSummary, `
    New-AssessmentRunManifest, `
    Get-RemediationContent, `
    Test-RemediationMap, `
    Test-FindingContract, `
    Test-IsEngineErrorFinding, `
    Test-IsAssessmentCoverageGapFinding, `
    Test-IsCoverageBlockingFinding, `
    Resolve-AssessmentScoringPolicy, `
    Get-PostureScore, `
    Export-AssessmentToWorkbook, `
    Compare-AssessmentBaseline, `
    Sort-FindingsBySeverity
