Set-StrictMode -Version Latest

function Get-ReportPropertyValue {
    [CmdletBinding()]
    param(
        [AllowNull()]$Object,
        [Parameter(Mandatory)][string]$Name
    )

    if ($null -eq $Object) { return $null }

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

function ConvertTo-ReportObjectArray {
    [CmdletBinding()]
    param([AllowNull()]$InputObject)

    if ($null -eq $InputObject) { return @() }
    return @($InputObject)
}

function ConvertTo-ReportBooleanFlag {
    [CmdletBinding()]
    param(
        [AllowNull()]$Value,
        [AllowNull()]$Default = $false
    )

    $values = @(
        ConvertTo-ReportObjectArray -InputObject $Value |
            Where-Object { $null -ne $_ }
    )

    if (@($values).Count -eq 0) { return $Default }
    if (@($values).Count -gt 1) {
        return (@(
                $values |
                    ForEach-Object { ConvertTo-ReportBooleanFlag -Value $_ -Default $false } |
                    Where-Object { $_ }
            ).Count -gt 0)
    }

    $entry = $values[0]
    if ($entry -is [bool]) { return [bool]$entry }

    if ($entry -is [byte] -or $entry -is [sbyte] -or $entry -is [int16] -or $entry -is [uint16] -or
        $entry -is [int32] -or $entry -is [uint32] -or $entry -is [int64] -or $entry -is [uint64] -or
        $entry -is [single] -or $entry -is [double] -or $entry -is [decimal]) {
        return ([double]$entry -ne 0)
    }

    $text = ([string]$entry).Trim()
    if (-not [string]::IsNullOrWhiteSpace($text)) {
        if ($text -match '^(true|1|yes|y|present|enabled)$') { return $true }
        if ($text -match '^(false|0|no|n|missing|disabled)$') { return $false }
    }

    return $Default
}

function Get-ReportUniqueTextArray {
    [CmdletBinding()]
    param([AllowNull()]$Items)

    @(
        ConvertTo-ReportObjectArray -InputObject $Items |
            Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } |
            ForEach-Object { [string]$_ } |
            Sort-Object -Unique
    )
}

function New-NormalizedReportFindingSummary {
    [CmdletBinding()]
    param([AllowNull()]$InputObject)

    [pscustomobject][ordered]@{
        TotalFindings             = [int](Get-ReportPropertyValue -Object $InputObject -Name 'TotalFindings')
        ScoredFindingCount        = [int](Get-ReportPropertyValue -Object $InputObject -Name 'ScoredFindingCount')
        AdvisoryFindingCount      = [int](Get-ReportPropertyValue -Object $InputObject -Name 'AdvisoryFindingCount')
        ManualReviewFindingCount  = [int](Get-ReportPropertyValue -Object $InputObject -Name 'ManualReviewFindingCount')
        CoverageFindingCount      = [int](Get-ReportPropertyValue -Object $InputObject -Name 'CoverageFindingCount')
        InformationalFindingCount = [int](Get-ReportPropertyValue -Object $InputObject -Name 'InformationalFindingCount')
    }
}

function New-NormalizedReportPostureScore {
    [CmdletBinding()]
    param(
        [AllowNull()]$PostureScore,
        [AllowNull()]$RunMetadata
    )

    $findingSummarySource = Get-ReportPropertyValue -Object $PostureScore -Name 'FindingSummary'
    if ($null -eq $findingSummarySource) {
        $findingSummarySource = Get-ReportPropertyValue -Object $RunMetadata -Name 'FindingSummary'
    }

    [pscustomobject][ordered]@{
        OverallScore              = Get-ReportPropertyValue -Object $PostureScore -Name 'OverallScore'
        Earned                    = [int](Get-ReportPropertyValue -Object $PostureScore -Name 'Earned')
        Possible                  = [int](Get-ReportPropertyValue -Object $PostureScore -Name 'Possible')
        ScorePublishable          = ConvertTo-ReportBooleanFlag -Value @((Get-ReportPropertyValue -Object $PostureScore -Name 'ScorePublishable'), (Get-ReportPropertyValue -Object $RunMetadata -Name 'ScorePublishable')) -Default $false
        ReadinessState            = [string]$(if (-not [string]::IsNullOrWhiteSpace([string](Get-ReportPropertyValue -Object $PostureScore -Name 'ReadinessState'))) { Get-ReportPropertyValue -Object $PostureScore -Name 'ReadinessState' } else { Get-ReportPropertyValue -Object $RunMetadata -Name 'ReadinessState' })
        ConsultantDraftReady      = ConvertTo-ReportBooleanFlag -Value @((Get-ReportPropertyValue -Object $PostureScore -Name 'ConsultantDraftReady'), (Get-ReportPropertyValue -Object $RunMetadata -Name 'ConsultantDraftReady')) -Default $false
        ClientDeliverableReady    = ConvertTo-ReportBooleanFlag -Value @((Get-ReportPropertyValue -Object $PostureScore -Name 'ClientDeliverableReady'), (Get-ReportPropertyValue -Object $RunMetadata -Name 'ClientDeliverableReady')) -Default $false
        ReadinessReasons          = @(
            @((Get-ReportUniqueTextArray -Items (Get-ReportPropertyValue -Object $PostureScore -Name 'ReadinessReasons'))) +
            @((Get-ReportUniqueTextArray -Items (Get-ReportPropertyValue -Object $RunMetadata -Name 'ReadinessReasons')))
        ) | Sort-Object -Unique
        ScoreWithheldReasons      = @(
            @((Get-ReportUniqueTextArray -Items (Get-ReportPropertyValue -Object $PostureScore -Name 'ScoreWithheldReasons'))) +
            @((Get-ReportUniqueTextArray -Items (Get-ReportPropertyValue -Object $RunMetadata -Name 'ScoreWithheldReasons')))
        ) | Sort-Object -Unique
        ScoringMode               = [string](Get-ReportPropertyValue -Object $PostureScore -Name 'ScoringMode')
        RunStatus                 = [string](Get-ReportPropertyValue -Object $PostureScore -Name 'RunStatus')
        PillarScores              = @(
            ConvertTo-ReportObjectArray -InputObject (Get-ReportPropertyValue -Object $PostureScore -Name 'PillarScores') |
                Where-Object { [string](Get-ReportPropertyValue -Object $_ -Name 'Pillar') -ne 'Identity' }
        )
        CoverageFailures          = @(
            @((ConvertTo-ReportObjectArray -InputObject (Get-ReportPropertyValue -Object $PostureScore -Name 'CoverageFailures'))) +
            @((ConvertTo-ReportObjectArray -InputObject (Get-ReportPropertyValue -Object $RunMetadata -Name 'CoverageFailures')))
        )
        CoverageIncomplete        = ConvertTo-ReportBooleanFlag -Value @((Get-ReportPropertyValue -Object $PostureScore -Name 'CoverageIncomplete'), (Get-ReportPropertyValue -Object $RunMetadata -Name 'CoverageIncomplete')) -Default $false
        CoverageWarnings          = @(Get-ReportUniqueTextArray -Items (Get-ReportPropertyValue -Object $PostureScore -Name 'CoverageWarnings'))
        FailedEngines             = @(
            @((Get-ReportUniqueTextArray -Items (Get-ReportPropertyValue -Object $PostureScore -Name 'FailedEngines'))) +
            @((Get-ReportUniqueTextArray -Items (Get-ReportPropertyValue -Object $RunMetadata -Name 'FailedEngines')))
        ) | Sort-Object -Unique
        ManualReviewHeavyPillars  = @(
            @((Get-ReportUniqueTextArray -Items (Get-ReportPropertyValue -Object $PostureScore -Name 'ManualReviewHeavyPillars'))) +
            @((Get-ReportUniqueTextArray -Items (Get-ReportPropertyValue -Object $RunMetadata -Name 'ManualReviewHeavyPillars')))
        ) | Where-Object { [string]$_ -ne 'Identity' } | Sort-Object -Unique
        CoverageState             = [string](Get-ReportPropertyValue -Object $PostureScore -Name 'CoverageState')
        CoverageGapFindingIds     = @((Get-ReportUniqueTextArray -Items (Get-ReportPropertyValue -Object $PostureScore -Name 'CoverageGapFindingIds')))
        CoverageBlockingFindingIds = @(
            @((Get-ReportUniqueTextArray -Items (Get-ReportPropertyValue -Object $PostureScore -Name 'CoverageBlockingFindingIds'))) +
            @((Get-ReportUniqueTextArray -Items (Get-ReportPropertyValue -Object $RunMetadata -Name 'CoverageBlockingFindingIds')))
        ) | Sort-Object -Unique
        CoverageBlockingFindingCount = [int](Get-ReportPropertyValue -Object $PostureScore -Name 'CoverageBlockingFindingCount')
        ExecutionFailureEngines   = @(
            @((Get-ReportUniqueTextArray -Items (Get-ReportPropertyValue -Object $PostureScore -Name 'ExecutionFailureEngines'))) +
            @((Get-ReportUniqueTextArray -Items (Get-ReportPropertyValue -Object $RunMetadata -Name 'ExecutionFailureEngines')))
        ) | Sort-Object -Unique
        PartialEvidenceEngines    = @(
            @((Get-ReportUniqueTextArray -Items (Get-ReportPropertyValue -Object $PostureScore -Name 'PartialEvidenceEngines'))) +
            @((Get-ReportUniqueTextArray -Items (Get-ReportPropertyValue -Object $RunMetadata -Name 'PartialEvidenceEngines')))
        ) | Sort-Object -Unique
        ManualReviewLimitedEngines = @(
            @((Get-ReportUniqueTextArray -Items (Get-ReportPropertyValue -Object $PostureScore -Name 'ManualReviewLimitedEngines'))) +
            @((Get-ReportUniqueTextArray -Items (Get-ReportPropertyValue -Object $RunMetadata -Name 'ManualReviewLimitedEngines')))
        ) | Sort-Object -Unique
        ScoredFindingCount        = [int](Get-ReportPropertyValue -Object $PostureScore -Name 'ScoredFindingCount')
        AdvisoryFindingCount      = [int](Get-ReportPropertyValue -Object $PostureScore -Name 'AdvisoryFindingCount')
        ManualReviewFindingCount  = [int](Get-ReportPropertyValue -Object $PostureScore -Name 'ManualReviewFindingCount')
        CoverageFindingCount      = [int](Get-ReportPropertyValue -Object $PostureScore -Name 'CoverageFindingCount')
        InformationalFindingCount = [int](Get-ReportPropertyValue -Object $PostureScore -Name 'InformationalFindingCount')
        FindingSummary            = New-NormalizedReportFindingSummary -InputObject $findingSummarySource
    }
}

function New-NormalizedReportRunMetadata {
    [CmdletBinding()]
    param([AllowNull()]$RunMetadata)

    $workbookExportResult = [pscustomobject][ordered]@{
        ExportMode          = [string](Get-ReportPropertyValue -Object (Get-ReportPropertyValue -Object $RunMetadata -Name 'WorkbookExportResult') -Name 'ExportMode')
        WorkbookPath        = [string](Get-ReportPropertyValue -Object (Get-ReportPropertyValue -Object $RunMetadata -Name 'WorkbookExportResult') -Name 'WorkbookPath')
        PrimaryPath         = [string](Get-ReportPropertyValue -Object (Get-ReportPropertyValue -Object $RunMetadata -Name 'WorkbookExportResult') -Name 'PrimaryPath')
        FallbackDirectory   = [string](Get-ReportPropertyValue -Object (Get-ReportPropertyValue -Object $RunMetadata -Name 'WorkbookExportResult') -Name 'FallbackDirectory')
        CreatedFiles        = @(ConvertTo-ReportObjectArray -InputObject (Get-ReportPropertyValue -Object (Get-ReportPropertyValue -Object $RunMetadata -Name 'WorkbookExportResult') -Name 'CreatedFiles'))
        SummaryPath         = [string](Get-ReportPropertyValue -Object (Get-ReportPropertyValue -Object $RunMetadata -Name 'WorkbookExportResult') -Name 'SummaryPath')
        DependencyAvailable = ConvertTo-ReportBooleanFlag -Value (Get-ReportPropertyValue -Object (Get-ReportPropertyValue -Object $RunMetadata -Name 'WorkbookExportResult') -Name 'DependencyAvailable') -Default $false
        Succeeded           = ConvertTo-ReportBooleanFlag -Value (Get-ReportPropertyValue -Object (Get-ReportPropertyValue -Object $RunMetadata -Name 'WorkbookExportResult') -Name 'Succeeded') -Default $false
        FailureMessage      = [string](Get-ReportPropertyValue -Object (Get-ReportPropertyValue -Object $RunMetadata -Name 'WorkbookExportResult') -Name 'FailureMessage')
    }
    $htmlExportResult = [pscustomobject][ordered]@{
        Generated               = ConvertTo-ReportBooleanFlag -Value (Get-ReportPropertyValue -Object (Get-ReportPropertyValue -Object $RunMetadata -Name 'HtmlExportResult') -Name 'Generated') -Default $false
        OutputPath              = [string](Get-ReportPropertyValue -Object (Get-ReportPropertyValue -Object $RunMetadata -Name 'HtmlExportResult') -Name 'OutputPath')
        AllowHtmlDelivery       = ConvertTo-ReportBooleanFlag -Value (Get-ReportPropertyValue -Object (Get-ReportPropertyValue -Object $RunMetadata -Name 'HtmlExportResult') -Name 'AllowHtmlDelivery') -Default $true
        DeliverableReady        = ConvertTo-ReportBooleanFlag -Value (Get-ReportPropertyValue -Object (Get-ReportPropertyValue -Object $RunMetadata -Name 'HtmlExportResult') -Name 'DeliverableReady') -Default $false
        RenderSucceeded         = ConvertTo-ReportBooleanFlag -Value (Get-ReportPropertyValue -Object (Get-ReportPropertyValue -Object $RunMetadata -Name 'HtmlExportResult') -Name 'RenderSucceeded') -Default $false
        RenderFailed            = ConvertTo-ReportBooleanFlag -Value (Get-ReportPropertyValue -Object (Get-ReportPropertyValue -Object $RunMetadata -Name 'HtmlExportResult') -Name 'RenderFailed') -Default $false
        FailureMessage          = [string](Get-ReportPropertyValue -Object (Get-ReportPropertyValue -Object $RunMetadata -Name 'HtmlExportResult') -Name 'FailureMessage')
        WatermarkedAsDiagnostic = ConvertTo-ReportBooleanFlag -Value (Get-ReportPropertyValue -Object (Get-ReportPropertyValue -Object $RunMetadata -Name 'HtmlExportResult') -Name 'WatermarkedAsDiagnostic') -Default $false
    }

    [pscustomobject][ordered]@{
        SchemaVersion                = [int](Get-ReportPropertyValue -Object $RunMetadata -Name 'SchemaVersion')
        AssessmentBuildVersion       = [string](Get-ReportPropertyValue -Object $RunMetadata -Name 'AssessmentBuildVersion')
        GeneratedAtUtc               = [string](Get-ReportPropertyValue -Object $RunMetadata -Name 'GeneratedAtUtc')
        ExecutionMode                = [string](Get-ReportPropertyValue -Object $RunMetadata -Name 'ExecutionMode')
        RunStatus                    = [string](Get-ReportPropertyValue -Object $RunMetadata -Name 'RunStatus')
        DeliverableReady             = ConvertTo-ReportBooleanFlag -Value (Get-ReportPropertyValue -Object $RunMetadata -Name 'DeliverableReady') -Default $false
        ScorePublishable             = ConvertTo-ReportBooleanFlag -Value (Get-ReportPropertyValue -Object $RunMetadata -Name 'ScorePublishable') -Default $false
        ReadinessState               = [string](Get-ReportPropertyValue -Object $RunMetadata -Name 'ReadinessState')
        ConsultantDraftReady         = ConvertTo-ReportBooleanFlag -Value (Get-ReportPropertyValue -Object $RunMetadata -Name 'ConsultantDraftReady') -Default $false
        ClientDeliverableReady       = ConvertTo-ReportBooleanFlag -Value (Get-ReportPropertyValue -Object $RunMetadata -Name 'ClientDeliverableReady') -Default $false
        ReadinessReasons             = @(Get-ReportUniqueTextArray -Items (Get-ReportPropertyValue -Object $RunMetadata -Name 'ReadinessReasons'))
        CoverageState                = [string](Get-ReportPropertyValue -Object $RunMetadata -Name 'CoverageState')
        CoverageIncomplete           = ConvertTo-ReportBooleanFlag -Value (Get-ReportPropertyValue -Object $RunMetadata -Name 'CoverageIncomplete') -Default $false
        ScoreWithheldReasons         = @(Get-ReportUniqueTextArray -Items (Get-ReportPropertyValue -Object $RunMetadata -Name 'ScoreWithheldReasons'))
        RunWarnings                  = @(Get-ReportUniqueTextArray -Items (Get-ReportPropertyValue -Object $RunMetadata -Name 'RunWarnings'))
        RunErrors                    = @(Get-ReportUniqueTextArray -Items (Get-ReportPropertyValue -Object $RunMetadata -Name 'RunErrors'))
        RunFailures                  = @(ConvertTo-ReportObjectArray -InputObject (Get-ReportPropertyValue -Object $RunMetadata -Name 'RunFailures'))
        CoverageFailures             = @(ConvertTo-ReportObjectArray -InputObject (Get-ReportPropertyValue -Object $RunMetadata -Name 'CoverageFailures'))
        FailedEngines                = @(Get-ReportUniqueTextArray -Items (Get-ReportPropertyValue -Object $RunMetadata -Name 'FailedEngines'))
        ExecutionFailureEngines      = @(Get-ReportUniqueTextArray -Items (Get-ReportPropertyValue -Object $RunMetadata -Name 'ExecutionFailureEngines'))
        PartialEvidenceEngines       = @(Get-ReportUniqueTextArray -Items (Get-ReportPropertyValue -Object $RunMetadata -Name 'PartialEvidenceEngines'))
        ManualReviewLimitedEngines   = @(Get-ReportUniqueTextArray -Items (Get-ReportPropertyValue -Object $RunMetadata -Name 'ManualReviewLimitedEngines'))
        CoverageBlockingFindingIds   = @(Get-ReportUniqueTextArray -Items (Get-ReportPropertyValue -Object $RunMetadata -Name 'CoverageBlockingFindingIds'))
        CoverageBlockingFindingCount = [int](Get-ReportPropertyValue -Object $RunMetadata -Name 'CoverageBlockingFindingCount')
        EngineResults                = @(ConvertTo-ReportObjectArray -InputObject (Get-ReportPropertyValue -Object $RunMetadata -Name 'EngineResults'))
        WorkbookExportResult         = $workbookExportResult
        HtmlExportResult             = $htmlExportResult
        FindingSummary               = New-NormalizedReportFindingSummary -InputObject (Get-ReportPropertyValue -Object $RunMetadata -Name 'FindingSummary')
        ManualReviewHeavyPillars     = @(
            Get-ReportUniqueTextArray -Items (Get-ReportPropertyValue -Object $RunMetadata -Name 'ManualReviewHeavyPillars') |
                Where-Object { [string]$_ -ne 'Identity' }
        )
        RemediationContentLoaded     = ConvertTo-ReportBooleanFlag -Value (Get-ReportPropertyValue -Object $RunMetadata -Name 'RemediationContentLoaded') -Default $false
        ParentHost                   = [string](Get-ReportPropertyValue -Object $RunMetadata -Name 'ParentHost')
        ParentPowerShellEdition      = [string](Get-ReportPropertyValue -Object $RunMetadata -Name 'ParentPowerShellEdition')
        ParentPowerShellVersion      = [string](Get-ReportPropertyValue -Object $RunMetadata -Name 'ParentPowerShellVersion')
        ChildRuntimeModel            = [string](Get-ReportPropertyValue -Object $RunMetadata -Name 'ChildRuntimeModel')
        RuntimeScratchPath           = [string](Get-ReportPropertyValue -Object $RunMetadata -Name 'RuntimeScratchPath')
        ChildProcessArtifactsRetained = ConvertTo-ReportBooleanFlag -Value (Get-ReportPropertyValue -Object $RunMetadata -Name 'ChildProcessArtifactsRetained') -Default $false
        ConnectionResults            = Get-ReportPropertyValue -Object $RunMetadata -Name 'ConnectionResults'
        AssessmentDependencies       = @(
            ConvertTo-ReportObjectArray -InputObject (Get-ReportPropertyValue -Object $RunMetadata -Name 'AssessmentDependencies') |
                Where-Object { $null -ne $_ }
        )
        WorkbookExportMode           = [string](Get-ReportPropertyValue -Object $RunMetadata -Name 'WorkbookExportMode')
        HtmlReportGenerated          = ConvertTo-ReportBooleanFlag -Value (Get-ReportPropertyValue -Object $RunMetadata -Name 'HtmlReportGenerated') -Default $false
    }
}

function Write-ReportHtmlOutput {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$OutputPath,
        [Parameter(Mandatory)][string]$Html
    )

    $directory = Split-Path -Path $OutputPath -Parent
    if (-not [string]::IsNullOrWhiteSpace($directory) -and -not (Test-Path -LiteralPath $directory)) {
        New-Item -Path $directory -ItemType Directory -Force | Out-Null
    }

    $tempPath = Join-Path $directory (([System.IO.Path]::GetFileName($OutputPath)) + '.' + [guid]::NewGuid().ToString('N') + '.tmp')
    $backupPath = $OutputPath + '.bak'
    $utf8Encoding = New-Object System.Text.UTF8Encoding($false)

    try {
        [System.IO.File]::WriteAllText($tempPath, $Html, $utf8Encoding)
        if (Test-Path -LiteralPath $OutputPath) {
            if (Test-Path -LiteralPath $backupPath) {
                Remove-Item -LiteralPath $backupPath -Force -ErrorAction SilentlyContinue
            }

            [System.IO.File]::Replace($tempPath, $OutputPath, $backupPath, $true)
            if (Test-Path -LiteralPath $backupPath) {
                Remove-Item -LiteralPath $backupPath -Force -ErrorAction SilentlyContinue
            }
        }
        else {
            [System.IO.File]::Move($tempPath, $OutputPath)
        }
    }
    catch {
        if (Test-Path -LiteralPath $tempPath) {
            Remove-Item -LiteralPath $tempPath -Force -ErrorAction SilentlyContinue
        }

        throw
    }

    return $OutputPath
}

function ConvertTo-ReportHtmlText {
    [CmdletBinding()]
    param([AllowNull()][string]$Value)

    if ($null -eq $Value) { return '' }
    return [System.Net.WebUtility]::HtmlEncode($Value)
}

function ConvertTo-ReportXmlText {
    [CmdletBinding()]
    param([AllowNull()][string]$Value)

    if ($null -eq $Value) { return '' }
    return [System.Security.SecurityElement]::Escape($Value)
}

function ConvertTo-ReportSlug {
    [CmdletBinding()]
    param([AllowNull()][string]$Text)

    if ([string]::IsNullOrWhiteSpace([string]$Text)) { return '' }
    return ([regex]::Replace(([string]$Text).ToLowerInvariant(), '[^a-z0-9]+', '-')).Trim('-')
}

function Get-EmbeddedReportLogoDataUri {
    [CmdletBinding()]
    param([AllowNull()]$Context)

    $existing = [string](Get-ReportPropertyValue -Object $Context -Name 'ReportLogoDataUri')
    if (-not [string]::IsNullOrWhiteSpace($existing)) {
        return $existing
    }

    $candidate = Join-Path $PSScriptRoot '..\Assets\consultim-it-logo.png'
    try {
        $fullPath = [System.IO.Path]::GetFullPath($candidate)
        if (Test-Path -Path $fullPath -PathType Leaf) {
            $bytes = [System.IO.File]::ReadAllBytes($fullPath)
            if (@($bytes).Count -gt 0) {
                return ('data:image/png;base64,{0}' -f [System.Convert]::ToBase64String($bytes))
            }
        }
    }
    catch {
    }

    return ''
}

function Get-ReportFindingSection {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Finding)

    $status   = [string](Get-ReportPropertyValue -Object $Finding -Name 'Status')
    $source   = [string](Get-ReportPropertyValue -Object $Finding -Name 'Source')
    $category = [string](Get-ReportPropertyValue -Object $Finding -Name 'Category')
    $id       = [string](Get-ReportPropertyValue -Object $Finding -Name 'Id')

    if ($status -eq 'Error') { return 'Errors / Coverage Gaps' }
    if ($source -eq 'EXO' -or $id -like 'EXO-*' -or $category -eq 'Email Security') { return 'Exchange Online' }
    if ($source -eq 'SPO' -or $id -like 'SPO-*') { return 'SharePoint Online' }
    if ($source -eq 'Teams' -or $id -like 'TEAMS-*' -or $category -eq 'Collaboration Security') { return 'Teams' }
    if ($source -eq 'Defender' -or $id -like 'DEF-*' -or $category -eq 'Threat Protection') { return 'Defender for Office 365' }
    return 'Other'
}

function Get-ReportCoverageInfo {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Finding,
        [Parameter(Mandatory)][hashtable]$ReportConfig
    )

    $status = [string](Get-ReportPropertyValue -Object $Finding -Name 'Status')
    $coverageState = [string](Get-ReportPropertyValue -Object $Finding -Name 'CoverageState')
    $evidence = Get-ReportPropertyValue -Object $Finding -Name 'Evidence'
    $manualReviewRequired = $false
    $coverageNote = ''

    if ($null -ne $evidence) {
        if ([string]::IsNullOrWhiteSpace($coverageState)) {
            $coverageState = [string](Get-ReportPropertyValue -Object $evidence -Name 'CoverageState')
        }
        $manualReviewRequired = ConvertTo-ReportBooleanFlag -Value (Get-ReportPropertyValue -Object $evidence -Name 'ManualReviewRequired') -Default $false
        foreach ($noteProperty in @('ManualReviewNote', 'Note', 'Error')) {
            $noteValue = [string](Get-ReportPropertyValue -Object $evidence -Name $noteProperty)
            if (-not [string]::IsNullOrWhiteSpace($noteValue)) {
                $coverageNote = $noteValue
                break
            }
        }
    }

    switch ($coverageState) {
        'NotApplicable' {
            return [pscustomobject]@{ Label = $ReportConfig.CoverageNotApplicableLabel; CssClass = 'coverage-notapplicable'; Note = ''; IsCoverageGap = $false }
        }
        'Incomplete' {
            if ([string]::IsNullOrWhiteSpace($coverageNote)) { $coverageNote = $ReportConfig.CoverageGapDefaultText }
            return [pscustomobject]@{ Label = $ReportConfig.CoverageIncompleteLabel; CssClass = 'coverage-incomplete'; Note = $coverageNote; IsCoverageGap = $true }
        }
        'ManualReview' {
            return [pscustomobject]@{ Label = $ReportConfig.CoverageManualReviewLabel; CssClass = 'coverage-manualreview'; Note = $coverageNote; IsCoverageGap = $false }
        }
    }

    switch ($status) {
        'NotApplicable' {
            return [pscustomobject]@{ Label = $ReportConfig.CoverageNotApplicableLabel; CssClass = 'coverage-notapplicable'; Note = ''; IsCoverageGap = $false }
        }
        'Error' {
            if ([string]::IsNullOrWhiteSpace($coverageNote)) { $coverageNote = $ReportConfig.CoverageGapDefaultText }
            return [pscustomobject]@{ Label = $ReportConfig.CoverageIncompleteLabel; CssClass = 'coverage-incomplete'; Note = $coverageNote; IsCoverageGap = $true }
        }
        'Review' {
            return [pscustomobject]@{ Label = $ReportConfig.CoverageManualReviewLabel; CssClass = 'coverage-manualreview'; Note = $coverageNote; IsCoverageGap = $false }
        }
        default {
            if ($manualReviewRequired) {
                return [pscustomobject]@{ Label = $ReportConfig.CoverageManualReviewLabel; CssClass = 'coverage-manualreview'; Note = $coverageNote; IsCoverageGap = $false }
            }

            return [pscustomobject]@{ Label = $ReportConfig.CoverageAssessedLabel; CssClass = 'coverage-assessed'; Note = ''; IsCoverageGap = $false }
        }
    }
}

function Get-ReportEvidenceProvenanceItems {
    [CmdletBinding()]
    param([AllowNull()]$Evidence)

    $provenance = Get-ReportPropertyValue -Object $Evidence -Name 'EvidenceProvenance'
    if ($null -eq $provenance) {
        return @()
    }

    if ($provenance -is [System.Collections.IDictionary]) {
        return @(
            foreach ($key in $provenance.Keys) {
                $item = $provenance[$key]
                if ($null -ne $item) {
                    $item
                }
            }
        )
    }

    return @(
        ConvertTo-ReportObjectArray -InputObject $provenance |
            Where-Object { $null -ne $_ }
    )
}

function Get-ReportEvidenceSourceLabel {
    [CmdletBinding()]
    param([AllowNull()][string]$Value)

    switch ([string]$Value) {
        'DirectConfig' { return 'Direct configuration evidence' }
        'SecureScoreProxy' { return 'Secure Score proxy evidence' }
        'RecommendationProxy' { return 'Recommendation/proxy evidence' }
        'Incomplete' { return 'Incomplete evidence' }
        default {
            if ([string]::IsNullOrWhiteSpace([string]$Value)) {
                return 'Not specified'
            }

            return [string]$Value
        }
    }
}

function Get-ReportEvidenceQualityLabel {
    [CmdletBinding()]
    param([AllowNull()][string]$Value)

    switch ([string]$Value) {
        'DirectConfiguration' { return 'Direct configuration' }
        'DerivedConfiguration' { return 'Derived configuration' }
        'AdvisorySignal' { return 'Advisory signal' }
        'BusinessContextReview' { return 'Business-context review' }
        'ManualReview' { return 'Manual review required' }
        'IncompleteEvidence' { return 'Incomplete evidence' }
        'Informational' { return 'Informational evidence' }
        'SecureScoreProxy' { return 'Secure Score proxy' }
        'RecommendationProxy' { return 'Recommendation proxy' }
        'HeuristicReview' { return 'Legacy heuristic review' }
        default {
            if ([string]::IsNullOrWhiteSpace([string]$Value)) {
                return 'Not specified'
            }

            return [string]$Value
        }
    }
}

function Get-ReportFindingEvidenceInfo {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Finding,
        [Parameter(Mandatory)][hashtable]$ReportConfig
    )

    $evidence = Get-ReportPropertyValue -Object $Finding -Name 'Evidence'
    $coverageState = [string](Get-ReportPropertyValue -Object $Finding -Name 'CoverageState')
    if ([string]::IsNullOrWhiteSpace($coverageState)) {
        $coverageState = [string](Get-ReportPropertyValue -Object $evidence -Name 'CoverageState')
    }
    if ([string]::IsNullOrWhiteSpace($coverageState)) {
        $coverageState = 'Assessed'
    }

    $evidenceQuality = [string](Get-ReportPropertyValue -Object $evidence -Name 'EvidenceQuality')
    $evidenceSourceType = [string](Get-ReportPropertyValue -Object $evidence -Name 'EvidenceSourceType')
    $manualReviewRequired = ConvertTo-ReportBooleanFlag -Value (Get-ReportPropertyValue -Object $evidence -Name 'ManualReviewRequired') -Default $false
    $manualReviewNote = ''
    foreach ($noteProperty in @('ManualReviewNote', 'Note', 'Error')) {
        $noteValue = [string](Get-ReportPropertyValue -Object $evidence -Name $noteProperty)
        if (-not [string]::IsNullOrWhiteSpace($noteValue)) {
            $manualReviewNote = $noteValue
            break
        }
    }

    $sourceCommands = Get-ReportUniqueTextArray -Items @(
        ConvertTo-ReportObjectArray -InputObject (Get-ReportPropertyValue -Object $evidence -Name 'SourceCommands')
        (Get-ReportPropertyValue -Object $evidence -Name 'SourceCommand')
    )
    $sourceApis = Get-ReportUniqueTextArray -Items @(
        ConvertTo-ReportObjectArray -InputObject (Get-ReportPropertyValue -Object $evidence -Name 'SourceApis')
        (Get-ReportPropertyValue -Object $evidence -Name 'SourceApi')
    )

    $coverageFailureTexts = @(
        foreach ($failure in @(ConvertTo-ReportObjectArray -InputObject (Get-ReportPropertyValue -Object $evidence -Name 'CoverageFailures'))) {
            $context = [string](Get-ReportPropertyValue -Object $failure -Name 'Context')
            $exceptionMessage = [string](Get-ReportPropertyValue -Object $failure -Name 'ExceptionMessage')
            if ([string]::IsNullOrWhiteSpace($exceptionMessage)) {
                $exceptionMessage = [string](Get-ReportPropertyValue -Object $failure -Name 'Message')
            }

            if ([string]::IsNullOrWhiteSpace($exceptionMessage)) {
                continue
            }

            if ([string]::IsNullOrWhiteSpace($context)) {
                $exceptionMessage
            }
            else {
                '{0}: {1}' -f $context, $exceptionMessage
            }
        }
    )

    $collectionWarnings = Get-ReportUniqueTextArray -Items (Get-ReportPropertyValue -Object $evidence -Name 'CollectionWarnings')
    $collectionTimestampUtc = [string](Get-ReportPropertyValue -Object $evidence -Name 'CollectionTimestampUtc')

    $provenanceItems = @(Get-ReportEvidenceProvenanceItems -Evidence $evidence)
    $betaEvidenceItems = @(
        foreach ($item in @($provenanceItems)) {
            if (ConvertTo-ReportBooleanFlag -Value (Get-ReportPropertyValue -Object $item -Name 'UsesBetaEndpoint') -Default $false) {
                $item
            }
        }
    )

    $betaEvidenceNotes = Get-ReportUniqueTextArray -Items @(
        (Get-ReportPropertyValue -Object $evidence -Name 'BetaEndpointNote')
        ($betaEvidenceItems | ForEach-Object { Get-ReportPropertyValue -Object $_ -Name 'BetaEndpointNote' })
    )

    $proxyEvidenceNote = switch ($evidenceSourceType) {
        'SecureScoreProxy' { 'This finding is based on Secure Score data rather than direct workload configuration.' }
        'RecommendationProxy' { 'This finding is based on recommendation/control-profile data rather than direct workload configuration.' }
        default { '' }
    }

    return [pscustomobject]@{
        CoverageState         = $coverageState
        CoverageStateLabel    = switch ($coverageState) {
            'Incomplete' { [string]$ReportConfig.CoverageIncompleteLabel }
            'ManualReview' { [string]$ReportConfig.CoverageManualReviewLabel }
            'NotApplicable' { [string]$ReportConfig.CoverageNotApplicableLabel }
            default { [string]$ReportConfig.CoverageAssessedLabel }
        }
        EvidenceQuality       = $evidenceQuality
        EvidenceQualityLabel  = Get-ReportEvidenceQualityLabel -Value $evidenceQuality
        EvidenceSourceType    = $evidenceSourceType
        EvidenceSourceLabel   = Get-ReportEvidenceSourceLabel -Value $evidenceSourceType
        ManualReviewRequired  = $manualReviewRequired
        ManualReviewNote      = $manualReviewNote
        SourceCommands        = @($sourceCommands)
        SourceApis            = @($sourceApis)
        CollectionTimestampUtc = $collectionTimestampUtc
        CoverageFailureTexts  = @($coverageFailureTexts)
        CollectionWarnings    = @($collectionWarnings)
        BetaEvidenceDetected  = (@($betaEvidenceItems).Count -gt 0) -or (ConvertTo-ReportBooleanFlag -Value (Get-ReportPropertyValue -Object $evidence -Name 'UsesBetaEndpoint') -Default $false)
        BetaEvidenceNotes     = @($betaEvidenceNotes)
        ProxyEvidenceNote     = $proxyEvidenceNote
    }
}

function New-ReportHorizontalBarChartSvg {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object[]]$Items,
        [Parameter(Mandatory)][string]$AriaLabel,
        [int]$ChartWidth = 720,
        [int]$LeftMargin = 188,
        [int]$RightMargin = 56,
        [int]$RowHeight = 32,
        [int]$TopMargin = 14,
        [int]$TrackHeight = 14,
        [int]$LabelFontSize = 13,
        [int]$ValueFontSize = 13
    )

    $safeItems = @($Items | Where-Object { $null -ne $_ })
    if (@($safeItems).Count -eq 0) {
        $emptyHeight = [Math]::Max(72, ($TopMargin + 14 + (4 * [Math]::Max($RowHeight, 24)) + 10))
        return "<svg class='chart-svg' viewBox='0 0 {0} {1}' role='img' aria-label='{2}'><rect x='0.5' y='0.5' width='{3}' height='{4}' rx='10' fill='var(--surface-2)' stroke='var(--border)' /><text x='24' y='{5}' fill='var(--text-muted)' font-size='14'>No chart data available.</text></svg>" -f `
            $ChartWidth, `
            $emptyHeight, `
            (ConvertTo-ReportXmlText $AriaLabel), `
            ($ChartWidth - 1), `
            ($emptyHeight - 1), `
            ([Math]::Round(($emptyHeight / 2) + 6))
    }

    $width = $ChartWidth
    $left = $LeftMargin
    $right = $RightMargin
    $rowHeight = [Math]::Max($RowHeight, 24)
    $top = [Math]::Max($TopMargin, 12)
    $trackHeight = [Math]::Max($TrackHeight, 10)
    $usableWidth = $width - $left - $right
    $maxValue = [double]((@($safeItems | ForEach-Object { [double]$_.Value } | Measure-Object -Maximum).Maximum))
    if ($maxValue -lt 1) { $maxValue = 1 }

    $height = $top + 14 + (@($safeItems).Count * $rowHeight) + 10
    $rows = New-Object System.Collections.Generic.List[string]
    $rows.Add(("<svg class='chart-svg' viewBox='0 0 $width $height' role='img' aria-label='{0}'>" -f (ConvertTo-ReportXmlText $AriaLabel)))
    $rows.Add(("<rect x='0.5' y='0.5' width='{0}' height='{1}' rx='12' fill='var(--surface-2)' stroke='var(--border)' />" -f ($width - 1), ($height - 1)))

    $index = 0
    foreach ($item in @($safeItems)) {
        $label = ConvertTo-ReportXmlText ([string]$item.Label)
        $value = [double]$item.Value
        $displayValue = if ([string]::IsNullOrWhiteSpace([string]$item.DisplayValue)) { [string][int]$value } else { [string]$item.DisplayValue }
        $color = if ([string]::IsNullOrWhiteSpace([string]$item.Color)) { 'var(--chart-accent)' } else { [string]$item.Color }
        $y = $top + 18 + ($index * $rowHeight)
        $barWidth = [Math]::Round(($value / $maxValue) * $usableWidth, 2)

        $rows.Add(("<text x='18' y='{0}' fill='var(--text-muted)' font-size='{2}'>{1}</text>" -f $y, $label, $LabelFontSize))
        $rows.Add(("<rect x='{0}' y='{1}' width='{2}' height='{3}' rx='7' fill='var(--chart-track)' />" -f $left, ($y - 11), $usableWidth, $trackHeight))
        $rows.Add(("<rect x='{0}' y='{1}' width='{2}' height='{3}' rx='7' fill='{4}' />" -f $left, ($y - 11), $barWidth, $trackHeight, $color))
        $rows.Add(("<text x='{0}' y='{1}' fill='var(--text)' font-size='{3}' text-anchor='end'>{2}</text>" -f ($width - 18), $y, (ConvertTo-ReportXmlText $displayValue), $ValueFontSize))
        $index++
    }

    $rows.Add('</svg>')
    return ($rows -join '')
}

function New-ReportStackedCategoryChartSvg {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object[]]$Items,
        [Parameter(Mandatory)][string]$AriaLabel
    )

    $safeItems = @($Items | Where-Object { $null -ne $_ })
    if (@($safeItems).Count -eq 0) {
        return "<svg class='chart-svg' viewBox='0 0 720 72' role='img' aria-label='{0}'><rect x='0.5' y='0.5' width='719' height='71' rx='10' fill='var(--surface-2)' stroke='var(--border)' /><text x='24' y='42' fill='var(--text-muted)' font-size='14'>No chart data available.</text></svg>" -f (ConvertTo-ReportXmlText $AriaLabel)
    }

    $width = 720
    $left = 196
    $right = 54
    $rowHeight = 34
    $top = 14
    $trackHeight = 14
    $usableWidth = $width - $left - $right
    $maxTotal = [double]((@($safeItems | ForEach-Object { [double]$_.Total } | Measure-Object -Maximum).Maximum))
    if ($maxTotal -lt 1) { $maxTotal = 1 }

    $statusColors = @{
        Failed        = 'var(--chart-fail)'
        Review        = 'var(--chart-review)'
        Passed        = 'var(--chart-pass)'
        Error         = 'var(--chart-error)'
        NotApplicable = 'var(--chart-na)'
    }

    $height = $top + 14 + (@($safeItems).Count * $rowHeight) + 10
    $rows = New-Object System.Collections.Generic.List[string]
    $rows.Add(("<svg class='chart-svg' viewBox='0 0 $width $height' role='img' aria-label='{0}'>" -f (ConvertTo-ReportXmlText $AriaLabel)))
    $rows.Add(("<rect x='0.5' y='0.5' width='{0}' height='{1}' rx='12' fill='var(--surface-2)' stroke='var(--border)' />" -f ($width - 1), ($height - 1)))

    $statusOrder = @('Failed', 'Review', 'Passed', 'Error', 'NotApplicable')
    $index = 0
    foreach ($item in @($safeItems)) {
        $label = ConvertTo-ReportXmlText ([string]$item.Label)
        $total = [double]$item.Total
        $y = $top + 18 + ($index * $rowHeight)
        $rows.Add(("<text x='18' y='{0}' fill='var(--text-muted)' font-size='13'>{1}</text>" -f $y, $label))
        $rows.Add(("<rect x='{0}' y='{1}' width='{2}' height='{3}' rx='7' fill='var(--chart-track)' />" -f $left, ($y - 11), $usableWidth, $trackHeight))

        $cursor = [double]$left
        foreach ($statusName in @($statusOrder)) {
            $segmentValue = [double](Get-ReportPropertyValue -Object $item -Name $statusName)
            if ($segmentValue -le 0) { continue }

            $segmentWidth = [Math]::Round(($segmentValue / $maxTotal) * $usableWidth, 2)
            $rows.Add(("<rect x='{0}' y='{1}' width='{2}' height='{3}' rx='7' fill='{4}' />" -f $cursor, ($y - 11), $segmentWidth, $trackHeight, $statusColors[$statusName]))
            $cursor += $segmentWidth
        }

        $rows.Add(("<text x='{0}' y='{1}' fill='var(--text)' font-size='13' text-anchor='end'>{2}</text>" -f ($width - 18), $y, (ConvertTo-ReportXmlText ([string][int]$total))))
        $index++
    }

    $rows.Add('</svg>')
    return ($rows -join '')
}

function New-ReportStatusDistributionSvg {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][hashtable]$Counts,
        [Parameter(Mandatory)][string]$AriaLabel
    )

    $statusOrder = @('Failed', 'Review', 'Passed', 'Error', 'NotApplicable')
    $statusColors = @{
        Failed        = 'var(--chart-fail)'
        Review        = 'var(--chart-review)'
        Passed        = 'var(--chart-pass)'
        Error         = 'var(--chart-error)'
        NotApplicable = 'var(--chart-na)'
    }

    $total = 0
    foreach ($statusName in @($statusOrder)) {
        $total += [int]$Counts[$statusName]
    }

    if ($total -le 0) {
        return "<svg class='chart-svg' viewBox='0 0 720 72' role='img' aria-label='{0}'><rect x='0.5' y='0.5' width='719' height='71' rx='10' fill='var(--surface-2)' stroke='var(--border)' /><text x='24' y='42' fill='var(--text-muted)' font-size='14'>No chart data available.</text></svg>" -f (ConvertTo-ReportXmlText $AriaLabel)
    }

    $rows = New-Object System.Collections.Generic.List[string]
    $rows.Add(("<svg class='chart-svg' viewBox='0 0 720 120' role='img' aria-label='{0}'>" -f (ConvertTo-ReportXmlText $AriaLabel)))
    $rows.Add("<rect x='0.5' y='0.5' width='719' height='119' rx='12' fill='var(--surface-2)' stroke='var(--border)' />")

    $cursor = 22.0
    $barWidth = 676.0
    foreach ($statusName in @($statusOrder)) {
        $value = [double]$Counts[$statusName]
        if ($value -le 0) { continue }

        $segmentWidth = [Math]::Round(($value / $total) * $barWidth, 2)
        $rows.Add(("<rect x='{0}' y='24' width='{1}' height='18' rx='9' fill='{2}' />" -f $cursor, $segmentWidth, $statusColors[$statusName]))
        if ($segmentWidth -gt 42) {
            $rows.Add(("<text x='{0}' y='37' fill='white' font-size='11' text-anchor='middle'>{1}</text>" -f ($cursor + ($segmentWidth / 2)), (ConvertTo-ReportXmlText ([string][int]$value))))
        }
        $cursor += $segmentWidth
    }

    $legendX = 24
    $legendY = 72
    foreach ($statusName in @($statusOrder)) {
        $value = [int]$Counts[$statusName]
        if ($value -le 0) { continue }

        $rows.Add(("<rect x='{0}' y='{1}' width='12' height='12' rx='3' fill='{2}' />" -f $legendX, $legendY, $statusColors[$statusName]))
        $rows.Add(("<text x='{0}' y='{1}' fill='var(--text-muted)' font-size='12'>{2}: {3}</text>" -f ($legendX + 18), ($legendY + 10), (ConvertTo-ReportXmlText $statusName), $value))
        $legendY += 18
    }

    $rows.Add('</svg>')
    return ($rows -join '')
}

function New-ReportEmptyChartSvg {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$AriaLabel,
        [int]$Height = 72,
        [string]$Message = 'No chart data available.'
    )

    return "<svg class='chart-svg' viewBox='0 0 720 {0}' role='img' aria-label='{1}'><rect x='0.5' y='0.5' width='719' height='{2}' rx='10' fill='var(--surface-2)' stroke='var(--border)' /><text x='24' y='{3}' fill='var(--text-muted)' font-size='14'>{4}</text></svg>" -f `
        $Height, `
        (ConvertTo-ReportXmlText $AriaLabel), `
        ($Height - 1), `
        ([Math]::Round(($Height / 2) + 6)), `
        (ConvertTo-ReportXmlText $Message)
}

function New-ReportDonutChartSvg {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object[]]$Items,
        [Parameter(Mandatory)][string]$AriaLabel
    )

    $safeItems = @($Items | Where-Object { $null -ne $_ -and [double]$_.Value -gt 0 })
    if (@($safeItems).Count -eq 0) {
        return New-ReportEmptyChartSvg -AriaLabel $AriaLabel -Height 280
    }

    $width = 720
    $height = 360
    $cx = 192
    $cy = 180
    $radius = 96
    $circumference = 2 * [Math]::PI * $radius
    $total = [double]((@($safeItems | ForEach-Object { [double]$_.Value } | Measure-Object -Sum).Sum))
    if ($total -le 0) {
        return New-ReportEmptyChartSvg -AriaLabel $AriaLabel -Height 280
    }

    $rows = New-Object System.Collections.Generic.List[string]
    $rows.Add(("<svg class='chart-svg' viewBox='0 0 $width $height' role='img' aria-label='{0}'>" -f (ConvertTo-ReportXmlText $AriaLabel)))
    $rows.Add(("<rect x='0.5' y='0.5' width='{0}' height='{1}' rx='12' fill='var(--surface-2)' stroke='var(--border)' />" -f ($width - 1), ($height - 1)))
    $rows.Add(("<circle cx='{0}' cy='{1}' r='{2}' fill='none' stroke='var(--chart-track)' stroke-width='24' />" -f $cx, $cy, $radius))

    $offset = 0.0
    foreach ($item in @($safeItems)) {
        $value = [double]$item.Value
        $dashLength = [Math]::Round(($value / $total) * $circumference, 2)
        $dashGap = [Math]::Round($circumference - $dashLength, 2)
        $color = if ([string]::IsNullOrWhiteSpace([string]$item.Color)) { 'var(--chart-accent)' } else { [string]$item.Color }
        $rows.Add(("<circle cx='{0}' cy='{1}' r='{2}' fill='none' stroke='{3}' stroke-width='24' stroke-linecap='butt' stroke-dasharray='{4} {5}' stroke-dashoffset='-{6}' transform='rotate(-90 {0} {1})' />" -f $cx, $cy, $radius, $color, $dashLength, $dashGap, [Math]::Round($offset, 2)))
        $offset += $dashLength
    }

    $rows.Add(("<text x='{0}' y='{1}' fill='var(--text-subtle)' font-size='13' text-anchor='middle'>Visible findings</text>" -f $cx, ($cy - 12)))
    $rows.Add(("<text x='{0}' y='{1}' fill='var(--text)' font-size='36' font-weight='700' text-anchor='middle'>{2}</text>" -f $cx, ($cy + 28), [int][Math]::Round($total, 0)))

    $legendX = 368
    $legendY = 84
    foreach ($item in @($safeItems)) {
        $color = if ([string]::IsNullOrWhiteSpace([string]$item.Color)) { 'var(--chart-accent)' } else { [string]$item.Color }
        $label = ConvertTo-ReportXmlText ([string]$item.Label)
        $valueText = if ([string]::IsNullOrWhiteSpace([string]$item.DisplayValue)) { [string][int][Math]::Round([double]$item.Value, 0) } else { [string]$item.DisplayValue }
        $rows.Add(("<rect x='{0}' y='{1}' width='12' height='12' rx='3' fill='{2}' />" -f $legendX, ($legendY - 10), $color))
        $rows.Add(("<text x='{0}' y='{1}' fill='var(--text)' font-size='14'>{2}</text>" -f ($legendX + 20), $legendY, $label))
        $rows.Add(("<text x='{0}' y='{1}' fill='var(--text-muted)' font-size='13'>{2}</text>" -f ($legendX + 20), ($legendY + 19), (ConvertTo-ReportXmlText $valueText)))
        $legendY += 48
    }

    $rows.Add('</svg>')
    return ($rows -join '')
}

function New-ReportSegmentedCategoryChartSvg {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object[]]$Items,
        [Parameter(Mandatory)][object[]]$Series,
        [Parameter(Mandatory)][string]$AriaLabel
    )

    $safeItems = @($Items | Where-Object { $null -ne $_ })
    if (@($safeItems).Count -eq 0 -or @($Series).Count -eq 0) {
        return New-ReportEmptyChartSvg -AriaLabel $AriaLabel -Height 96
    }

    $width = 720
    $left = 214
    $right = 56
    $rowHeight = 38
    $top = 16
    $trackHeight = 14
    $usableWidth = $width - $left - $right
    $maxTotal = [double]((@(
                $safeItems |
                    ForEach-Object {
                        $sum = 0.0
                        foreach ($seriesItem in @($Series)) {
                            $sum += [double](Get-ReportPropertyValue -Object $_ -Name ([string](Get-ReportPropertyValue -Object $seriesItem -Name 'Name')))
                        }
                        if ($sum -le 0) {
                            [double](Get-ReportPropertyValue -Object $_ -Name 'Total')
                        }
                        else {
                            $sum
                        }
                    } |
                    Measure-Object -Maximum
            ).Maximum))
    if ($maxTotal -lt 1) { $maxTotal = 1 }

    $height = $top + 18 + (@($safeItems).Count * $rowHeight) + 18
    $rows = New-Object System.Collections.Generic.List[string]
    $rows.Add(("<svg class='chart-svg' viewBox='0 0 $width $height' role='img' aria-label='{0}'>" -f (ConvertTo-ReportXmlText $AriaLabel)))
    $rows.Add(("<rect x='0.5' y='0.5' width='{0}' height='{1}' rx='12' fill='var(--surface-2)' stroke='var(--border)' />" -f ($width - 1), ($height - 1)))

    $index = 0
    foreach ($item in @($safeItems)) {
        $label = ConvertTo-ReportXmlText ([string](Get-ReportPropertyValue -Object $item -Name 'Label'))
        $total = [double](Get-ReportPropertyValue -Object $item -Name 'Total')
        if ($total -le 0) {
            $total = 0
            foreach ($seriesItem in @($Series)) {
                $total += [double](Get-ReportPropertyValue -Object $item -Name ([string](Get-ReportPropertyValue -Object $seriesItem -Name 'Name')))
            }
        }

        $y = $top + 18 + ($index * $rowHeight)
        $rows.Add(("<text x='18' y='{0}' fill='var(--text-muted)' font-size='13'>{1}</text>" -f $y, $label))
        $rows.Add(("<rect x='{0}' y='{1}' width='{2}' height='{3}' rx='7' fill='var(--chart-track)' />" -f $left, ($y - 11), $usableWidth, $trackHeight))

        $cursor = [double]$left
        foreach ($seriesItem in @($Series)) {
            $propertyName = [string](Get-ReportPropertyValue -Object $seriesItem -Name 'Name')
            $segmentValue = [double](Get-ReportPropertyValue -Object $item -Name $propertyName)
            if ($segmentValue -le 0) { continue }
            $segmentWidth = [Math]::Round(($segmentValue / $maxTotal) * $usableWidth, 2)
            $segmentColor = [string](Get-ReportPropertyValue -Object $seriesItem -Name 'Color')
            $rows.Add(("<rect x='{0}' y='{1}' width='{2}' height='{3}' rx='7' fill='{4}' />" -f $cursor, ($y - 11), $segmentWidth, $trackHeight, $segmentColor))
            $cursor += $segmentWidth
        }

        $displayValue = [string](Get-ReportPropertyValue -Object $item -Name 'DisplayValue')
        if ([string]::IsNullOrWhiteSpace($displayValue)) {
            $displayValue = [string][int][Math]::Round($total, 0)
        }
        $rows.Add(("<text x='{0}' y='{1}' fill='var(--text)' font-size='13' text-anchor='end'>{2}</text>" -f ($width - 18), $y, (ConvertTo-ReportXmlText $displayValue)))
        $index++
    }

    $rows.Add('</svg>')
    return ($rows -join '')
}

function New-ReportRadarChartSvg {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object[]]$Items,
        [Parameter(Mandatory)][string]$AriaLabel
    )

    $safeItems = @($Items | Where-Object { $null -ne $_ })
    if (@($safeItems).Count -eq 0) {
        return New-ReportEmptyChartSvg -AriaLabel $AriaLabel -Height 380
    }

    $width = 820
    $height = 430
    $cx = 250
    $cy = 215
    $radius = 148
    $ringCount = 5
    $maxValue = 100.0

    $rows = New-Object System.Collections.Generic.List[string]
    $rows.Add(("<svg class='chart-svg' viewBox='0 0 $width $height' role='img' aria-label='{0}'>" -f (ConvertTo-ReportXmlText $AriaLabel)))
    $rows.Add(("<rect x='0.5' y='0.5' width='{0}' height='{1}' rx='12' fill='var(--surface-2)' stroke='var(--border)' />" -f ($width - 1), ($height - 1)))

    for ($ring = 1; $ring -le $ringCount; $ring++) {
        $ringRadius = [Math]::Round(($radius / $ringCount) * $ring, 2)
        $ringPoints = @()
        for ($index = 0; $index -lt @($safeItems).Count; $index++) {
            $angle = (-90 + ((360 / @($safeItems).Count) * $index)) * ([Math]::PI / 180)
            $x = [Math]::Round($cx + ($ringRadius * [Math]::Cos($angle)), 2)
            $y = [Math]::Round($cy + ($ringRadius * [Math]::Sin($angle)), 2)
            $ringPoints += ('{0},{1}' -f $x, $y)
        }
        $rows.Add(("<polygon points='{0}' fill='none' stroke='var(--border)' stroke-width='1' />" -f ($ringPoints -join ' ')))
        $rows.Add(("<text x='{0}' y='{1}' fill='var(--text-subtle)' font-size='12'>{2}</text>" -f ($cx + 6), ($cy - $ringRadius + 14), [int](($ring / $ringCount) * $maxValue)))
    }

    $currentPoints = @()
    $targetPoints = @()
    for ($index = 0; $index -lt @($safeItems).Count; $index++) {
        $item = $safeItems[$index]
        $angle = (-90 + ((360 / @($safeItems).Count) * $index)) * ([Math]::PI / 180)
        $labelRadius = $radius + 34
        $axisX = [Math]::Round($cx + ($radius * [Math]::Cos($angle)), 2)
        $axisY = [Math]::Round($cy + ($radius * [Math]::Sin($angle)), 2)
        $labelX = [Math]::Round($cx + ($labelRadius * [Math]::Cos($angle)), 2)
        $labelY = [Math]::Round($cy + ($labelRadius * [Math]::Sin($angle)), 2)
        $rows.Add(("<line x1='{0}' y1='{1}' x2='{2}' y2='{3}' stroke='var(--border)' stroke-width='1' />" -f $cx, $cy, $axisX, $axisY))
        $rows.Add(("<text x='{0}' y='{1}' fill='var(--text-muted)' font-size='13' text-anchor='middle'>{2}</text>" -f $labelX, $labelY, (ConvertTo-ReportXmlText ([string](Get-ReportPropertyValue -Object $item -Name 'Label')))))

        $currentValue = [Math]::Max([Math]::Min([double](Get-ReportPropertyValue -Object $item -Name 'Current'), $maxValue), 0)
        $targetValue = [Math]::Max([Math]::Min([double](Get-ReportPropertyValue -Object $item -Name 'Target'), $maxValue), 0)

        $currentRadius = [Math]::Round(($currentValue / $maxValue) * $radius, 2)
        $targetRadius = [Math]::Round(($targetValue / $maxValue) * $radius, 2)
        $currentPoints += ('{0},{1}' -f ([Math]::Round($cx + ($currentRadius * [Math]::Cos($angle)), 2)), ([Math]::Round($cy + ($currentRadius * [Math]::Sin($angle)), 2)))
        $targetPoints += ('{0},{1}' -f ([Math]::Round($cx + ($targetRadius * [Math]::Cos($angle)), 2)), ([Math]::Round($cy + ($targetRadius * [Math]::Sin($angle)), 2)))
    }

    $rows.Add(("<polygon points='{0}' fill='rgba(31, 138, 76, 0.18)' stroke='var(--chart-pass)' stroke-width='2.5' />" -f ($currentPoints -join ' ')))
    $rows.Add(("<polygon points='{0}' fill='rgba(15, 76, 129, 0.08)' stroke='var(--brand)' stroke-width='2' stroke-dasharray='6 5' />" -f ($targetPoints -join ' ')))

    $legendX = 532
    $legendY = 148
    $legendItems = @(
        [pscustomobject]@{ Color = 'var(--chart-pass)'; Label = 'Current score'; Note = 'Automated controls only' }
        [pscustomobject]@{ Color = 'var(--brand)'; Label = 'Target baseline'; Note = 'Internal operating benchmark' }
    )
    foreach ($legendItem in @($legendItems)) {
        $rows.Add(("<rect x='{0}' y='{1}' width='12' height='12' rx='3' fill='{2}' />" -f $legendX, ($legendY - 10), (Get-ReportPropertyValue -Object $legendItem -Name 'Color')))
        $rows.Add(("<text x='{0}' y='{1}' fill='var(--text)' font-size='14'>{2}</text>" -f ($legendX + 20), $legendY, (ConvertTo-ReportXmlText ([string](Get-ReportPropertyValue -Object $legendItem -Name 'Label')))))
        $rows.Add(("<text x='{0}' y='{1}' fill='var(--text-muted)' font-size='13'>{2}</text>" -f ($legendX + 20), ($legendY + 19), (ConvertTo-ReportXmlText ([string](Get-ReportPropertyValue -Object $legendItem -Name 'Note')))))
        $legendY += 48
    }

    $rows.Add('</svg>')
    return ($rows -join '')
}

function Get-ExecutiveThemeItems {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object[]]$FindingRecords,
        [string[]]$FailedEngines,
        [string[]]$ManualReviewHeavyPillars,
        [string[]]$CoverageWarnings,
        [int]$CriticalHighFailures
    )

    $themes = New-Object System.Collections.Generic.List[string]
    if (@($FailedEngines).Count -gt 0) {
        $themes.Add(('Coverage incomplete in this run due to failed or incomplete engines: {0}.' -f (@($FailedEngines) -join ', ')))
    }
    if (@($ManualReviewHeavyPillars).Count -gt 0) {
        $themes.Add(('Manual review required remains elevated in these pillars: {0}.' -f (@($ManualReviewHeavyPillars) -join ', ')))
    }
    if ($CriticalHighFailures -gt 0) {
        $themes.Add(('Priority remediation focus: {0} critical/high failed finding(s) were identified.' -f $CriticalHighFailures))
    }

    $atRiskCategories = @(
        $FindingRecords |
            Where-Object { $_.Status -in @('Failed', 'Review', 'Error') } |
            Group-Object -Property Category |
            Sort-Object Count -Descending
    )
    foreach ($categoryGroup in @($atRiskCategories | Select-Object -First 3)) {
        $categoryName = if ([string]::IsNullOrWhiteSpace([string]$categoryGroup.Name)) { 'Uncategorized' } else { [string]$categoryGroup.Name }
        $themes.Add(('{0}: {1} finding(s) require remediation, validation, or coverage follow-up.' -f $categoryName, @($categoryGroup.Group).Count))
    }

    foreach ($warning in @($CoverageWarnings)) {
        if ($themes.Count -ge 5) { break }
        if (-not [string]::IsNullOrWhiteSpace([string]$warning)) {
            $themes.Add([string]$warning)
        }
    }

    if ($themes.Count -eq 0) {
        $themes.Add('No failed, review, or coverage-gap findings were produced in this run.')
    }

    return @($themes | Select-Object -Unique | Select-Object -First 5)
}

function New-M365HTMLReport {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$Context,
        [Parameter(Mandatory)][object[]]$Findings,
        [Parameter(Mandatory)][string]$OutputPath,
        [object]$PostureScore = $null,
        [object]$RunMetadata = $null,
        [string]$JsonDownloadLink = '',
        [string]$WorkbookDownloadLink = '',
        [ValidateSet('Workbook', 'CsvFallback', 'NotAvailable', 'Failed')][string]$WorkbookExportMode = 'NotAvailable',
        [AllowNull()][Nullable[bool]]$AllowHtmlDelivery = $null,
        [AllowNull()][Nullable[bool]]$DeliverableReady = $null,
        [AllowNull()][Nullable[bool]]$ScorePublishable = $null
    )

    if (-not (Get-Command -Name 'Get-RemediationContent' -ErrorAction SilentlyContinue)) {
        throw 'Get-RemediationContent is not available. Ensure Internal-Functions.psm1 is imported before calling New-M365HTMLReport.'
    }

    $ReportConfig = [ordered]@{
        PageTitle                     = 'Consultim-IT | Office 365 Security Assessment Assistance Report'
        BrandName                     = 'Consultim-IT'
        BrandWebsite                  = 'https://consultim-it.com/'
        HeaderTitle                   = 'Office 365 Security Assessment Assistance Report'
        HeaderSubtitle                = 'Consultant-led assessment assistance for Office 365 security posture review and prioritization.'
        ScopeNoteLabel                = 'Scope note'
        ScopeNoteText                 = 'This is a workload-focused Office 365 security assessment assistance report covering Exchange Online, SharePoint Online, Microsoft Teams, and Defender for Office 365. Identity posture is assessed separately by a dedicated Entra ID assessment solution. This report does not replace consultant judgment, manual validation, or client-specific exception review.'
        ExecutiveSummaryTitle         = 'Executive Summary'
        ExecutiveDashboardTitle       = 'Executive Dashboard'
        ExecutiveDashboardText        = 'Visualize the current automated workload posture, assurance composition, risk concentration, and consultant-validation burden before moving into technical detail.'
        WorkloadHighlightsTitle       = 'Workload Highlights'
        WorkloadHighlightsText        = 'Workload cards summarize where automated evidence is strongest, where remediation pressure is highest, and where consultant validation still needs to focus.'
        FindingsOverviewTitle         = 'Assurance Views'
        MasterIndexTitle             = 'Master Finding Index'
        MasterIndexText              = 'Searchable and filterable master index across automated controls and consultant-review items. Use the assurance track labels to keep deterministic control results distinct from review-oriented findings.'
        FindingsBySectionTitle        = 'Findings by Workload'
        DetailedFindingsTitle         = 'Detailed Findings'
        AppendixTitle                 = 'Appendix'
        FailedLabel                   = 'Failed'
        ReviewLabel                   = 'Review'
        PassedLabel                   = 'Passed'
        ErrorLabel                    = 'Error'
        NotApplicableLabel            = 'Not Applicable'
        CoverageStatusTitle           = 'Coverage Status'
        CoverageAssessedLabel         = 'Assessed'
        CoverageManualReviewLabel     = 'Manual review required'
        CoverageIncompleteLabel       = 'Coverage incomplete'
        CoverageNotApplicableLabel    = 'Not Applicable'
        CoverageGapDefaultText        = 'Coverage incomplete for this finding in this run.'
        CoverageIncompleteText        = 'Score interpretation limited for impacted domains.'
        CoverageCompleteText          = 'Coverage complete for the assessed domains in this run.'
        ConsultantDraftTitle          = 'CONSULTANT DRAFT / MANUAL REVIEW REQUIRED'
        ConsultantDraftText           = 'This run is technically complete and score-publishable, but manual-review burden remains too high for unattended client delivery. Treat it as a consultant draft until the listed domains are validated.'
        ConsultantDraftBadgeLabel     = 'Consultant draft'
        ClientDeliverableBadgeLabel   = 'Client deliverable ready'
        FailedEnginesLabel            = 'Failed or incomplete engines'
        ManualReviewHeavyLabel        = 'Manual review required'
        NotAssessedLabel              = 'Not assessed in this run'
        PartialLabel                  = 'Partial'
        AssessedLabel                 = 'Assessed'
        PostureScoreLabel             = 'Automated workload posture score'
        PostureScoreLimitedLabel      = 'Score interpretation limited'
        WeightedPointsLabel           = 'Weighted points'
        KeyThemesTitle                = 'Key Themes'
        PriorityActionsTitle          = 'Priority Actions'
        HotspotSummaryTitle           = 'Risk Hotspots'
        ConsultantNoteTitle           = 'Consultant Note'
        ConsultantNoteText            = 'Use this report to support consultant-led triage, prioritization, and validation. Automated controls provide the strongest assurance where direct configuration evidence was collected. Consultant-review items remain visible for follow-up, but they are not equivalent to deterministic automated control failures.'
        AutomatedControlsTitle        = 'Automated Controls'
        AutomatedControlsText         = 'These findings are backed by deterministic, directly collected, or strongly defensible automated evidence and drive the published workload posture score and primary summary charts.'
        ConsultantReviewTitle         = 'Consultant Review Items'
        ConsultantReviewText          = 'These findings remain important, but they require human validation, tenant context, assignment review, or broader cross-workload confirmation before they should be treated as final control conclusions.'
        FiltersTitle                  = 'Filters'
        SearchLabel                   = 'Search'
        SearchPlaceholder             = 'Search by title, id, category, owner, or source'
        SeverityFilterLabel           = 'Severity'
        StatusFilterLabel             = 'Status'
        CategoryFilterLabel           = 'Category'
        PillarFilterLabel             = 'Pillar'
        AllSeveritiesLabel            = 'All severities'
        AllStatusesLabel              = 'All statuses'
        AllCategoriesLabel            = 'All categories'
        AllPillarsLabel               = 'All pillars'
        HidePassedLabel               = 'Hide passed'
        SelectedOnlyLabel             = 'Show only selected action-plan items'
        ErrorsOnlyLabel               = 'Show only errors/coverage gaps'
        ResetFiltersLabel             = 'Reset filters'
        ThemeToggleLightLabel         = 'Switch to light mode'
        ThemeToggleDarkLabel          = 'Switch to dark mode'
        DownloadJsonLabel             = 'Download JSON'
        DownloadWorkbookLabel         = 'Download Workbook'
        DownloadSummaryCsvLabel       = 'Download Summary CSV'
        NonDeliverableTitle           = 'NON-DELIVERABLE / COVERAGE FAILURE'
        NonDeliverableText            = 'Mandatory coverage gates failed for this run. Treat this HTML as an internal diagnostic artifact rather than a deliverable for external presentation.'
        DegradedRunTitle              = 'Completed with coverage gaps'
        DegradedRunText               = 'Coverage gaps or manual-review limits were recorded for this run. Review the run state before using the findings externally.'
        ScoreWithheldLabel            = 'Score withheld'
        ScoreWithheldText             = 'A publishable posture score was intentionally withheld for this run.'
        ScoreNotPublishableLabel      = 'Withheld / Not publishable'
        RunStatusLabel                = 'Run status'
        ExecutionModeLabel            = 'Execution mode'
        DeliverableStateLabel         = 'Client deliverable'
        ReadinessStateLabel           = 'Readiness state'
        ReadinessReasonsLabel         = 'Readiness considerations'
        EvidenceQualityLabel          = 'Evidence quality'
        EvidenceSourceLabel           = 'Evidence source'
        CoverageStateLabel            = 'Coverage state'
        AssuranceTrackLabel           = 'Assurance track'
        AutomatedControlLabel         = 'Automated control'
        ManualReviewTrackLabel        = 'Manual review'
        AdvisoryTrackLabel            = 'Advisory'
        InformationalTrackLabel       = 'Informational'
        CoverageGapTrackLabel         = 'Coverage gap'
        ManualReviewNoteLabel         = 'Manual review note'
        SourceCommandLabel            = 'Source command'
        SourceApiLabel                = 'Source API'
        CollectionTimestampLabel      = 'Collected at'
        ProxyEvidenceLabel            = 'Proxy evidence'
        BetaEvidenceLabel             = 'Beta evidence'
        CoverageFailuresLabel         = 'Coverage limitations'
        CollectionWarningsLabel       = 'Collector warnings'
        OverviewEmptyLabel            = 'No findings match the current filters.'
        SectionEmptyLabel             = 'No findings match the current filters in this section.'
        DetailsEmptyLabel             = 'No detailed findings match the current filters.'
        NoSpecificObjectsLabel        = 'No specific objects identified.'
        WhyItMattersLabel             = 'Why It Matters'
        RemediationTitle              = 'Remediation'
        TechnicalEvidenceLabel        = 'Technical Evidence (JSON)'
        AffectedObjectsLabel          = 'Affected Objects'
        OwnerHintLabel                = 'Owner hint'
        SourceLabel                   = 'Source'
        CategoryLabel                 = 'Category'
        PillarLabel                   = 'Pillar'
        CoverageLabel                 = 'Coverage'
        PlannerTitle                  = 'Action Plan'
        InternalUseOnlyLabel          = 'Internal use only'
        DiagnosticWatermarkLabel      = 'Diagnostic output'
        DiagnosticWatermarkText       = 'Coverage gates failed or score publication was withheld. Treat this section as internal diagnostic content, not a client-ready deliverable.'
        PlannerSelectedLabel          = 'Selected findings'
        PlannerSelectedHighLabel      = 'Selected critical/high'
        PlannerOwnersLabel            = 'Selected owners'
        PlannerEmptyLabel             = 'No findings selected yet.'
        PlannerOwnerEmptyLabel        = 'No owner hints are available for the selected findings.'
        PlannerCheckboxLabel          = 'Add to action plan'
        PlannerPlanLabel              = 'Plan'
        ExportCsvLabel                = 'Export selected plan to CSV'
        ExportJsonLabel               = 'Export selected plan to JSON'
        SectionCountLabel             = 'Visible findings'
        PermissionsTitle              = 'Permissions Used'
        AssessmentDependenciesTitle   = 'Assessment Dependencies'
        RuntimeDiagnosticsTitle       = 'Runtime Diagnostics'
        MethodologyTitle              = 'Methodology Note'
        DifferentialTitle             = 'Differential Collection Note'
        DisclaimersTitle              = 'Coverage Disclaimers'
        MethodologyText               = 'This report reflects a point-in-time workload assessment of Exchange Online, SharePoint Online, Microsoft Teams, and Defender for Office 365. The published score is an automated workload posture score based only on score-eligible controls with direct or strongly defensible evidence. Identity posture is assessed separately and is not scored as a pillar in this Office 365 assessment product.'
        DifferentialText              = 'Collection depth can vary by licensing, permissions, runtime health, Microsoft Graph response quality, and feature enablement. Automated assurance is strongest for direct configuration checks and weaker where policy assignment, tenant intent, identity dependencies, or broader compliance context still require consultant validation.'
        FooterText                    = 'Prepared as an Office 365 security assessment assistance artifact by Consultim-IT.'
        FooterWebsiteLabel            = 'consultim-it.com'
        HeroScoreTitle                = 'Automated workload posture score'
        HeroReadinessTitle            = 'Readiness outlook'
        HeroKeyMessagesTitle          = 'Key messages'
        HeroHotspotTitle              = 'Workload hotspots'
        ChartSeverityTitle            = 'Findings by Severity'
        ChartStatusTitle              = 'Automated Control Status Distribution'
        ChartCategoryTitle            = 'Automated Findings by Category'
        ChartPillarTitle              = 'Automated Workload Pillar Summary'
        ChartWorkloadTitle            = 'Findings by Workload'
        ChartAssuranceTitle           = 'Assurance Composition'
        ChartHotspotTitle             = 'Workload Risk Hotspots'
        ChartManualReviewBurdenTitle  = 'Manual-Review Burden by Workload'
        ChartRadarTitle               = 'Workload Posture vs Target Baseline'
        ChartRadarNote                = 'Target baseline is an internal operating benchmark for consultant discussion. It is not a Microsoft-published universal tenant threshold.'
        ChartCoverageNote             = 'Coverage incomplete. Pillar score interpretation remains limited for impacted domains.'
        TargetBaselineScore           = 85
        TargetBaselineLabel           = 'Internal target baseline'
    }

    $sectionOrder = @(
        'Exchange Online',
        'SharePoint Online',
        'Teams',
        'Defender for Office 365',
        'Other',
        'Errors / Coverage Gaps'
    )
    $sectionDescriptions = @{
        'Exchange Online'         = 'Email security configuration including anti-phishing, anti-spam, Safe Links, DKIM, DMARC, modern authentication, and audit logging.'
        'SharePoint Online'       = 'SharePoint and OneDrive sharing controls, data protection policies, unmanaged device access, and site security posture.'
        'Teams'                   = 'Microsoft Teams external access, guest configuration, meeting security, application governance, and collaboration controls.'
        'Defender for Office 365' = 'Threat protection policies, preset security policies, Secure Score posture, and advanced threat detection coverage.'
        'Other'                   = 'Additional findings not mapped to a specific Office 365 workload.'
        'Errors / Coverage Gaps'  = 'Engine failures, partial collection, and findings that limit confidence or score interpretation.'
    }

    $reportTimestamp = if ($null -ne (Get-ReportPropertyValue -Object $Context -Name 'CreatedAtUtc')) {
        [datetime](Get-ReportPropertyValue -Object $Context -Name 'CreatedAtUtc')
    }
    elseif ($null -ne (Get-ReportPropertyValue -Object $Context -Name 'AssessmentTime')) {
        [datetime](Get-ReportPropertyValue -Object $Context -Name 'AssessmentTime')
    }
    else {
        [datetime]::UtcNow
    }

    $tenantName = [string](Get-ReportPropertyValue -Object $Context -Name 'TenantName')
    $tenantId = [string](Get-ReportPropertyValue -Object $Context -Name 'TenantId')
    $tenantDomain = [string](Get-ReportPropertyValue -Object $Context -Name 'TenantPrimaryDomain')
    $graphContext = Get-ReportPropertyValue -Object $Context -Name 'GraphContext'
    $rawRemediationMap = Get-ReportPropertyValue -Object $Context -Name 'RemediationMap'
    $contextRemediationMap = @{}
    if ($rawRemediationMap -is [System.Collections.IDictionary]) {
        foreach ($entry in $rawRemediationMap.GetEnumerator()) {
            $contextRemediationMap[[string]$entry.Key] = $entry.Value
        }
    }
    elseif ($null -ne $rawRemediationMap) {
        foreach ($property in $rawRemediationMap.PSObject.Properties) {
            $contextRemediationMap[[string]$property.Name] = $property.Value
        }
    }
    $logoDataUri = Get-EmbeddedReportLogoDataUri -Context $Context

    $normalizedRunMetadata = New-NormalizedReportRunMetadata -RunMetadata $RunMetadata
    $normalizedPostureScore = New-NormalizedReportPostureScore -PostureScore $PostureScore -RunMetadata $normalizedRunMetadata
    $normalizedWorkbookExportResult = Get-ReportPropertyValue -Object $normalizedRunMetadata -Name 'WorkbookExportResult'
    $normalizedHtmlExportResult = Get-ReportPropertyValue -Object $normalizedRunMetadata -Name 'HtmlExportResult'
    $runtimeGraphConnection = Get-ReportPropertyValue -Object (Get-ReportPropertyValue -Object $normalizedRunMetadata -Name 'ConnectionResults') -Name 'Graph'
    $runtimePermissionScopes = @(Get-ReportUniqueTextArray -Items (Get-ReportPropertyValue -Object $runtimeGraphConnection -Name 'Scopes'))
    $permissionsUsed = if (@($runtimePermissionScopes).Count -gt 0) {
        @($runtimePermissionScopes)
    }
    else {
        @(Get-ReportUniqueTextArray -Items (Get-ReportPropertyValue -Object $graphContext -Name 'Scopes'))
    }
    $assessmentDependencies = @(
        ConvertTo-ReportObjectArray -InputObject (Get-ReportPropertyValue -Object $normalizedRunMetadata -Name 'AssessmentDependencies') |
            Where-Object { $null -ne $_ }
    )
    if (@($assessmentDependencies).Count -eq 0) {
        $assessmentDependencies = @(
            [pscustomobject]@{
                Area        = 'Identity posture'
                Type        = 'OutOfScope'
                Description = 'Identity posture is assessed separately by a dedicated Entra ID security assessment solution.'
            }
            [pscustomobject]@{
                Area        = 'Workload scope'
                Type        = 'InScope'
                Description = 'This report focuses on Exchange Online, SharePoint Online, Microsoft Teams, and Defender for Office 365.'
            }
            [pscustomobject]@{
                Area        = 'Cross-workload dependencies'
                Type        = 'Dependency'
                Description = 'Some workload findings reference identity, access-policy, or compliance dependencies, but they do not replace a dedicated identity assessment.'
            }
            [pscustomobject]@{
                Area        = 'Consultant validation'
                Type        = 'Validation'
                Description = 'Manual-review, advisory, and informational findings remain visible for consultant follow-up and tenant-context validation.'
            }
        )
    }

    $runStatus = [string](Get-ReportPropertyValue -Object $normalizedRunMetadata -Name 'RunStatus')
    if ([string]::IsNullOrWhiteSpace($runStatus)) {
        $runStatus = 'Completed'
    }
    $executionMode = [string](Get-ReportPropertyValue -Object $normalizedRunMetadata -Name 'ExecutionMode')
    if ([string]::IsNullOrWhiteSpace($executionMode)) {
        $executionMode = 'BestEffort'
    }
    $deliverableReady = if ($PSBoundParameters.ContainsKey('DeliverableReady') -and $null -ne $DeliverableReady) {
        [bool]$DeliverableReady
    }
    else {
        ConvertTo-ReportBooleanFlag -Value (Get-ReportPropertyValue -Object $normalizedRunMetadata -Name 'DeliverableReady') -Default $true
    }
    $scorePublishable = if ($PSBoundParameters.ContainsKey('ScorePublishable') -and $null -ne $ScorePublishable) {
        [bool]$ScorePublishable
    }
    else {
        ConvertTo-ReportBooleanFlag -Value (Get-ReportPropertyValue -Object $normalizedRunMetadata -Name 'ScorePublishable') -Default $true
    }
    $allowHtmlDelivery = if ($PSBoundParameters.ContainsKey('AllowHtmlDelivery') -and $null -ne $AllowHtmlDelivery) {
        [bool]$AllowHtmlDelivery
    }
    else {
        ConvertTo-ReportBooleanFlag -Value (Get-ReportPropertyValue -Object $normalizedHtmlExportResult -Name 'AllowHtmlDelivery') -Default $true
    }
    $readinessState = [string](Get-ReportPropertyValue -Object $normalizedRunMetadata -Name 'ReadinessState')
    if ([string]::IsNullOrWhiteSpace($readinessState)) {
        $readinessState = [string](Get-ReportPropertyValue -Object $normalizedPostureScore -Name 'ReadinessState')
    }
    if ([string]::IsNullOrWhiteSpace($readinessState)) {
        if ((-not $allowHtmlDelivery) -or (-not $deliverableReady) -or (-not $scorePublishable)) {
            $readinessState = 'InternalDiagnostic'
        }
        else {
            $readinessState = 'ClientDeliverable'
        }
    }
    $consultantDraftReady = ConvertTo-ReportBooleanFlag -Value @((Get-ReportPropertyValue -Object $normalizedRunMetadata -Name 'ConsultantDraftReady'), (Get-ReportPropertyValue -Object $normalizedPostureScore -Name 'ConsultantDraftReady')) -Default $false
    $clientDeliverableReady = ConvertTo-ReportBooleanFlag -Value @((Get-ReportPropertyValue -Object $normalizedRunMetadata -Name 'ClientDeliverableReady'), (Get-ReportPropertyValue -Object $normalizedPostureScore -Name 'ClientDeliverableReady')) -Default $false
    $readinessReasons = @(
        @((Get-ReportUniqueTextArray -Items (Get-ReportPropertyValue -Object $normalizedRunMetadata -Name 'ReadinessReasons'))) +
        @((Get-ReportUniqueTextArray -Items (Get-ReportPropertyValue -Object $normalizedPostureScore -Name 'ReadinessReasons')))
    ) | Sort-Object -Unique
    $isInternalDiagnostic = (-not $allowHtmlDelivery) -or $readinessState -eq 'InternalDiagnostic'
    $isConsultantDraft = ($readinessState -eq 'ConsultantDraft')
    $isNonDeliverable = $isInternalDiagnostic

    $postureOverall = [string](Get-ReportPropertyValue -Object $normalizedPostureScore -Name 'OverallScore')
    $posturePossible = 0
    $postureEarned = 0
    try { $posturePossible = [int](Get-ReportPropertyValue -Object $normalizedPostureScore -Name 'Possible') } catch { $posturePossible = 0 }
    try { $postureEarned = [int](Get-ReportPropertyValue -Object $normalizedPostureScore -Name 'Earned') } catch { $postureEarned = 0 }

    $coverageIncomplete = ConvertTo-ReportBooleanFlag -Value (Get-ReportPropertyValue -Object $normalizedPostureScore -Name 'CoverageIncomplete') -Default $false
    $scoreWithheldReasons = Get-ReportUniqueTextArray -Items (Get-ReportPropertyValue -Object $normalizedPostureScore -Name 'ScoreWithheldReasons')
    $coverageWarnings = Get-ReportUniqueTextArray -Items (Get-ReportPropertyValue -Object $normalizedPostureScore -Name 'CoverageWarnings')
    $failedEngines = Get-ReportUniqueTextArray -Items (Get-ReportPropertyValue -Object $normalizedPostureScore -Name 'FailedEngines')
    $engineResults = @(
        ConvertTo-ReportObjectArray -InputObject (Get-ReportPropertyValue -Object $normalizedRunMetadata -Name 'EngineResults') |
            Where-Object { $null -ne $_ }
    )
    $executionFailureEngines = Get-ReportUniqueTextArray -Items (Get-ReportPropertyValue -Object $normalizedPostureScore -Name 'ExecutionFailureEngines')
    if (@($executionFailureEngines).Count -eq 0) {
        $executionFailureEngines = @(
            foreach ($engineResult in @($engineResults)) {
                if (ConvertTo-ReportBooleanFlag -Value (Get-ReportPropertyValue -Object $engineResult -Name 'ExecutionFailed') -Default $false) {
                    [string](Get-ReportPropertyValue -Object $engineResult -Name 'EngineName')
                }
            }
        ) | Sort-Object -Unique
    }
    if (@($executionFailureEngines).Count -eq 0) {
        $executionFailureEngines = @($failedEngines)
    }
    $partialEvidenceEngines = Get-ReportUniqueTextArray -Items (Get-ReportPropertyValue -Object $normalizedPostureScore -Name 'PartialEvidenceEngines')
    if (@($partialEvidenceEngines).Count -eq 0) {
        $partialEvidenceEngines = @(
            foreach ($engineResult in @($engineResults)) {
                if ([string](Get-ReportPropertyValue -Object $engineResult -Name 'ChildProcessState') -eq 'CompletedWithCoverageGaps') {
                    [string](Get-ReportPropertyValue -Object $engineResult -Name 'EngineName')
                }
            }
        ) | Sort-Object -Unique
    }
    $manualReviewLimitedEngines = Get-ReportUniqueTextArray -Items (Get-ReportPropertyValue -Object $normalizedPostureScore -Name 'ManualReviewLimitedEngines')
    if (@($manualReviewLimitedEngines).Count -eq 0) {
        $manualReviewLimitedEngines = @(
            foreach ($engineResult in @($engineResults)) {
                if (ConvertTo-ReportBooleanFlag -Value (Get-ReportPropertyValue -Object $engineResult -Name 'ManualReviewLimited') -Default $false) {
                    [string](Get-ReportPropertyValue -Object $engineResult -Name 'EngineName')
                }
            }
        ) | Sort-Object -Unique
    }
    $coverageBlockingFindingCount = [int](Get-ReportPropertyValue -Object $normalizedPostureScore -Name 'CoverageBlockingFindingCount')
    if ($coverageBlockingFindingCount -le 0) {
        $coverageBlockingFindingCount = [int](Get-ReportPropertyValue -Object $normalizedRunMetadata -Name 'CoverageBlockingFindingCount')
    }
    $manualReviewHeavyPillars = Get-ReportUniqueTextArray -Items (Get-ReportPropertyValue -Object $normalizedPostureScore -Name 'ManualReviewHeavyPillars')
    $coverageFailureTexts = @(
        foreach ($failure in @(ConvertTo-ReportObjectArray -InputObject (Get-ReportPropertyValue -Object $normalizedPostureScore -Name 'CoverageFailures'))) {
            $context = [string](Get-ReportPropertyValue -Object $failure -Name 'Context')
            $exceptionMessage = [string](Get-ReportPropertyValue -Object $failure -Name 'ExceptionMessage')
            if ([string]::IsNullOrWhiteSpace($exceptionMessage)) {
                $exceptionMessage = [string](Get-ReportPropertyValue -Object $failure -Name 'Message')
            }

            if ([string]::IsNullOrWhiteSpace($exceptionMessage)) {
                continue
            }

            if ([string]::IsNullOrWhiteSpace($context)) {
                $exceptionMessage
            }
            else {
                '{0}: {1}' -f $context, $exceptionMessage
            }
        }
    )
    $pillarScoreItems = @(
        ConvertTo-ReportObjectArray -InputObject (Get-ReportPropertyValue -Object $normalizedPostureScore -Name 'PillarScores') |
            Where-Object { $null -ne $_ }
    )

    $normalizedFindings = @(
        ConvertTo-ReportObjectArray -InputObject $Findings |
            Where-Object { $null -ne $_ }
    )
    $reportRemediationCache = @{}

    $findingRecords = @(
        foreach ($finding in @($normalizedFindings)) {
            $remediationKey = [string](Get-ReportPropertyValue -Object $finding -Name 'RemediationKey')
            if (-not $reportRemediationCache.ContainsKey($remediationKey)) {
                $reportRemediationCache[$remediationKey] = Get-RemediationContent -RemediationKey $remediationKey -RemediationMap $contextRemediationMap
            }
            $remediation = $reportRemediationCache[$remediationKey]
            $coverage = Get-ReportCoverageInfo -Finding $finding -ReportConfig $ReportConfig
            $id = [string](Get-ReportPropertyValue -Object $finding -Name 'Id')
            $title = [string](Get-ReportPropertyValue -Object $finding -Name 'Title')
            $severity = [string](Get-ReportPropertyValue -Object $finding -Name 'Severity')
            $status = [string](Get-ReportPropertyValue -Object $finding -Name 'Status')
            $category = [string](Get-ReportPropertyValue -Object $finding -Name 'Category')
            $pillar = [string](Get-ReportPropertyValue -Object $finding -Name 'ZeroTrustPillar')
            if ($pillar -eq 'Identity') { $pillar = '' }
            $source = [string](Get-ReportPropertyValue -Object $finding -Name 'Source')
            $whyItMatters = [string](Get-ReportPropertyValue -Object $finding -Name 'WhyItMatters')
            $ownerHint = [string](Get-ReportPropertyValue -Object $remediation -Name 'OwnerHint')
            $affectedObjects = @(
                ConvertTo-ReportObjectArray -InputObject (Get-ReportPropertyValue -Object $finding -Name 'AffectedObjects') |
                    Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } |
                    ForEach-Object { [string]$_ } |
                    Sort-Object -Unique
            )
            $section = Get-ReportFindingSection -Finding $finding
            $evidenceInfo = Get-ReportFindingEvidenceInfo -Finding $finding -ReportConfig $ReportConfig
            $scoreEligibility = [string](Get-ReportPropertyValue -Object $finding -Name 'ScoreEligibility')
            if ([string]::IsNullOrWhiteSpace($scoreEligibility)) {
                $scoreEligibility = switch ($status) {
                    'Passed' { 'Scored' }
                    'Failed' { 'Scored' }
                    'Review' { 'ManualReview' }
                    'Error' { 'CoverageOnly' }
                    default { 'Informational' }
                }
            }
            $assuranceTrackLabel = switch ($scoreEligibility) {
                'Scored' { [string]$ReportConfig.AutomatedControlLabel; break }
                'ManualReview' { [string]$ReportConfig.ManualReviewTrackLabel; break }
                'Advisory' { [string]$ReportConfig.AdvisoryTrackLabel; break }
                'Informational' { [string]$ReportConfig.InformationalTrackLabel; break }
                'CoverageOnly' { [string]$ReportConfig.CoverageGapTrackLabel; break }
                default { [string]$ReportConfig.InformationalTrackLabel }
            }
            $assuranceTrackSlug = ConvertTo-ReportSlug -Text $assuranceTrackLabel

            if ([string]::IsNullOrWhiteSpace($category)) { $category = 'Uncategorized' }
            if ([string]::IsNullOrWhiteSpace($pillar)) { $pillar = 'Unmapped' }
            if ([string]::IsNullOrWhiteSpace($source)) { $source = '-' }
            if ([string]::IsNullOrWhiteSpace($ownerHint)) { $ownerHint = 'Unassigned' }

            [pscustomobject]@{
                Finding         = $finding
                Remediation     = $remediation
                Coverage        = $coverage
                Id              = $id
                Title           = $title
                Severity        = $severity
                Status          = $status
                Category        = $category
                Pillar          = $pillar
                Source          = $source
                OwnerHint       = $ownerHint
                WhyItMatters    = $whyItMatters
                AffectedObjects = @($affectedObjects)
                Section         = $section
                EvidenceInfo    = $evidenceInfo
                ScoreEligibility = $scoreEligibility
                AssuranceTrackLabel = $assuranceTrackLabel
                AssuranceTrackSlug  = $assuranceTrackSlug
                SearchText      = ((@($id, $title, $severity, $status, $category, $pillar, $source, $ownerHint, $section, $whyItMatters, $assuranceTrackLabel) + @($affectedObjects)) -join ' ').ToLowerInvariant()
                SeveritySlug    = ConvertTo-ReportSlug -Text $severity
                StatusSlug      = ConvertTo-ReportSlug -Text $status
                CategorySlug    = ConvertTo-ReportSlug -Text $category
                PillarSlug      = ConvertTo-ReportSlug -Text $pillar
                SourceSlug      = ConvertTo-ReportSlug -Text $source
                IsSelectable    = ($status -in @('Failed', 'Review'))
                IsCoverageGap   = [bool]($coverage.IsCoverageGap -or $evidenceInfo.CoverageState -eq 'Incomplete')
            }
        }
    )
    $automatedFindingRecords = @(
        $findingRecords |
            Where-Object { $_.ScoreEligibility -eq 'Scored' }
    )
    $consultantReviewFindingRecords = @(
        $findingRecords |
            Where-Object { $_.ScoreEligibility -in @('ManualReview', 'Advisory', 'Informational') }
    )
    $renderOverviewRows = {
        param(
            [AllowEmptyCollection()][object[]]$Records = @()
        )

        (@(
                foreach ($record in @($Records)) {
                    $plannerInline = if ((-not $isNonDeliverable) -and $record.IsSelectable) {
                        '<label class="planner-inline"><input type="checkbox" class="planner-checkbox" data-finding-id="{0}" /><span>{1}</span></label>' -f `
                            (ConvertTo-ReportHtmlText $record.Id), `
                            (ConvertTo-ReportHtmlText ([string]$ReportConfig.PlannerPlanLabel))
                    }
                    else {
                        ''
                    }

                    @"
<tr data-overview-row data-finding-id="$(ConvertTo-ReportHtmlText $record.Id)" data-search="$(ConvertTo-ReportHtmlText $record.SearchText)" data-severity="$(ConvertTo-ReportHtmlText $record.SeveritySlug)" data-status="$(ConvertTo-ReportHtmlText $record.StatusSlug)" data-category="$(ConvertTo-ReportHtmlText $record.CategorySlug)" data-pillar="$(ConvertTo-ReportHtmlText $record.PillarSlug)" data-source="$(ConvertTo-ReportHtmlText $record.SourceSlug)" data-coveragegap="$([string]$record.IsCoverageGap.ToString().ToLowerInvariant())">
  <td class="sev-$(ConvertTo-ReportHtmlText $record.SeveritySlug)">$(ConvertTo-ReportHtmlText $record.Severity)</td>
  <td><a href="#detail-$(ConvertTo-ReportHtmlText $record.Id)">$(ConvertTo-ReportHtmlText $record.Id)</a></td>
  <td>
    <div class="overview-title-cell">
      <a href="#detail-$(ConvertTo-ReportHtmlText $record.Id)">$(ConvertTo-ReportHtmlText $record.Title)</a>
      $plannerInline
    </div>
  </td>
  <td class="status-$(ConvertTo-ReportHtmlText $record.StatusSlug)">$(ConvertTo-ReportHtmlText $record.Status)</td>
  <td>$(ConvertTo-ReportHtmlText $record.Category)</td>
  <td>$(ConvertTo-ReportHtmlText $record.Pillar)</td>
  <td>$(ConvertTo-ReportHtmlText $record.OwnerHint)</td>
  <td>$(ConvertTo-ReportHtmlText $record.Source)</td>
</tr>
"@
                }
            ) -join '')
    }

    $severityOrder = @('Critical', 'High', 'Medium', 'Low', 'Informational')
    $statusOrder = @('Failed', 'Review', 'Passed', 'Error', 'NotApplicable')
    $statusLabels = @{
        Failed        = $ReportConfig.FailedLabel
        Review        = $ReportConfig.ReviewLabel
        Passed        = $ReportConfig.PassedLabel
        Error         = $ReportConfig.ErrorLabel
        NotApplicable = $ReportConfig.NotApplicableLabel
    }
    $severityColorMap = @{
        Critical      = 'var(--chart-error)'
        High          = 'var(--chart-fail)'
        Medium        = 'var(--chart-review)'
        Low           = 'var(--chart-pass)'
        Informational = 'var(--chart-na)'
    }
    $severityRank = @{
        Critical      = 5
        High          = 4
        Medium        = 3
        Low           = 2
        Informational = 1
    }
    $statusPriority = @{
        Failed        = 4
        Error         = 3
        Review        = 2
        Passed        = 1
        NotApplicable = 0
    }
    $workloadSources = @('EXO', 'SPO', 'Teams', 'Defender')
    $workloadLabels = @{
        'EXO'      = 'Exchange Online'
        'SPO'      = 'SharePoint Online'
        'Teams'    = 'Teams'
        'Defender' = 'Defender for Office 365'
    }
    $targetBaselineScore = 85
    try { $targetBaselineScore = [int]$ReportConfig.TargetBaselineScore } catch { $targetBaselineScore = 85 }
    if ($targetBaselineScore -lt 0 -or $targetBaselineScore -gt 100) { $targetBaselineScore = 85 }

    $failCount = @($automatedFindingRecords | Where-Object { $_.Status -eq 'Failed' }).Count
    $reviewCount = @($automatedFindingRecords | Where-Object { $_.Status -eq 'Review' }).Count
    $passCount = @($automatedFindingRecords | Where-Object { $_.Status -eq 'Passed' }).Count
    $errorCount = @($automatedFindingRecords | Where-Object { $_.Status -eq 'Error' }).Count
    $consultantReviewCount = @($consultantReviewFindingRecords).Count
    $manualReviewCount = @($findingRecords | Where-Object { $_.ScoreEligibility -eq 'ManualReview' }).Count
    $advisoryCount = @($findingRecords | Where-Object { $_.ScoreEligibility -eq 'Advisory' }).Count
    $informationalCount = @($findingRecords | Where-Object { $_.ScoreEligibility -eq 'Informational' }).Count
    $criticalHighFailures = @(
        $automatedFindingRecords |
            Where-Object { $_.Status -eq 'Failed' -and $_.Severity -in @('Critical', 'High') }
    ).Count
    $highCriticalFindingCount = @(
        $findingRecords |
            Where-Object { $_.Severity -in @('Critical', 'High') -and $_.Status -in @('Failed', 'Review', 'Error') }
    ).Count
    $priorityRemediationCount = @(
        $findingRecords |
            Where-Object {
                ($_.Status -eq 'Failed' -and $_.ScoreEligibility -eq 'Scored') -or
                ($_.Status -in @('Failed', 'Review') -and $_.Severity -in @('Critical', 'High'))
            }
    ).Count

    $themeItems = Get-ExecutiveThemeItems `
        -FindingRecords @($findingRecords) `
        -FailedEngines @($failedEngines) `
        -ManualReviewHeavyPillars @($manualReviewHeavyPillars) `
        -CoverageWarnings @($coverageWarnings) `
        -CriticalHighFailures $criticalHighFailures
    if ($consultantReviewCount -gt 0) {
        $themeItems = @(
            @($themeItems) +
            @(('Consultant validation required: {0} manual-review, advisory, or informational finding(s) remain outside the automated workload score.' -f $consultantReviewCount))
        ) | Select-Object -Unique | Select-Object -First 6
    }

    $workloadDashboardItems = @(
        foreach ($workloadSource in @($workloadSources)) {
            $workloadAll = @($findingRecords | Where-Object { $_.Source -eq $workloadSource })
            $workloadAutomated = @($automatedFindingRecords | Where-Object { $_.Source -eq $workloadSource })
            $workloadManual = @($findingRecords | Where-Object { $_.Source -eq $workloadSource -and $_.ScoreEligibility -eq 'ManualReview' })
            $workloadAdvisory = @($findingRecords | Where-Object { $_.Source -eq $workloadSource -and $_.ScoreEligibility -eq 'Advisory' })
            $workloadInformational = @($findingRecords | Where-Object { $_.Source -eq $workloadSource -and $_.ScoreEligibility -eq 'Informational' })
            $workloadFailedScored = @($workloadAutomated | Where-Object { $_.Status -eq 'Failed' }).Count
            $workloadPriorityCount = @(
                $workloadAll |
                    Where-Object { $_.Severity -in @('Critical', 'High') -and $_.Status -in @('Failed', 'Review', 'Error') }
            ).Count
            $workloadAutomatedTotal = @($workloadAutomated | Where-Object { $_.Status -ne 'NotApplicable' }).Count
            $workloadAutomatedPassed = @($workloadAutomated | Where-Object { $_.Status -eq 'Passed' }).Count
            $workloadCurrentScore = if ($workloadAutomatedTotal -gt 0) {
                [int][Math]::Round(($workloadAutomatedPassed / [double]$workloadAutomatedTotal) * 100, 0)
            }
            else {
                0
            }
            $topIssueRecord = @(
                $workloadAll |
                    Where-Object { $_.Status -in @('Failed', 'Review', 'Error') } |
                    Sort-Object -Property `
                    @{ Expression = { $severityRank[[string]$_.Severity] }; Descending = $true }, `
                    @{ Expression = { $statusPriority[[string]$_.Status] }; Descending = $true }, `
                    @{ Expression = { [string]$_.Title }; Descending = $false } |
                    Select-Object -First 1
            )
            $topIssueTitle = if (@($topIssueRecord).Count -gt 0) {
                [string]$topIssueRecord[0].Title
            }
            else {
                'No failed or review finding currently dominates this workload.'
            }
            $summaryText = if ($workloadFailedScored -gt 0) {
                ('Immediate remediation attention is concentrated around {0} failed automated control(s) in this workload.' -f $workloadFailedScored)
            }
            elseif (@($workloadManual).Count -gt 0) {
                ('Automated coverage is stable here, but consultant validation still remains for {0} review-oriented item(s).' -f @($workloadManual).Count)
            }
            elseif (@($workloadAll).Count -gt 0) {
                'Automated evidence is comparatively strong in this workload and no failed scored controls are currently concentrated here.'
            }
            else {
                'No findings were produced for this workload in the current report data.'
            }

            [pscustomobject]@{
                Source             = $workloadSource
                Label              = $workloadLabels[$workloadSource]
                Total              = @($workloadAll).Count
                FailedScored       = $workloadFailedScored
                ManualReview       = @($workloadManual).Count
                Advisory           = @($workloadAdvisory).Count
                Informational      = @($workloadInformational).Count
                Priority           = $workloadPriorityCount
                HotspotValue       = ($workloadFailedScored + $workloadPriorityCount)
                AutomatedTotal     = $workloadAutomatedTotal
                AutomatedPassed    = $workloadAutomatedPassed
                CurrentScore       = $workloadCurrentScore
                TargetScore        = $targetBaselineScore
                TopIssueTitle      = $topIssueTitle
                SummaryText        = $summaryText
                HighestSeverity    = if (@($workloadAll).Count -gt 0) {
                    [string]((@(
                                    $workloadAll |
                                        Sort-Object -Property @{ Expression = { $severityRank[[string]$_.Severity] }; Descending = $true } |
                                        Select-Object -First 1
                                )[0]).Severity)
                } else { '' }
            }
        }
    )

    $highestRiskWorkloadItems = @(
        $workloadDashboardItems |
            Where-Object { $_.HotspotValue -gt 0 } |
            Sort-Object -Property @{ Expression = { [int]$_.HotspotValue }; Descending = $true }, @{ Expression = { [string]$_.Label }; Descending = $false }
    )
    $manualReviewHotspotItems = @(
        $workloadDashboardItems |
            Where-Object { $_.ManualReview -gt 0 } |
            Sort-Object -Property @{ Expression = { [int]$_.ManualReview }; Descending = $true }, @{ Expression = { [string]$_.Label }; Descending = $false }
    )
    $strongestAutomatedWorkload = @(
        $workloadDashboardItems |
            Where-Object { $_.AutomatedTotal -gt 0 } |
            Sort-Object -Property @{ Expression = { [int]$_.CurrentScore }; Descending = $true }, @{ Expression = { [int]$_.FailedScored }; Descending = $false }, @{ Expression = { [string]$_.Label }; Descending = $false } |
            Select-Object -First 1
    )
    $highestRiskWorkloadLabel = if (@($highestRiskWorkloadItems).Count -gt 0) {
        (@($highestRiskWorkloadItems | Select-Object -First 2 -ExpandProperty Label) -join ', ')
    }
    else {
        'No acute hotspot'
    }
    $highestRiskWorkloadNote = if (@($highestRiskWorkloadItems).Count -gt 0) {
        ('Highest current risk concentration: {0}.' -f ((@($highestRiskWorkloadItems | Select-Object -First 2 | ForEach-Object { '{0} ({1})' -f $_.Label, $_.HotspotValue }) -join '; ')))
    }
    else {
        'No workload currently concentrates failed scored controls or high-priority follow-up findings.'
    }
    $manualReviewHotspotNote = if (@($manualReviewHotspotItems).Count -gt 0) {
        ('Consultant validation is most concentrated in {0}.' -f ((@($manualReviewHotspotItems | Select-Object -First 2 | ForEach-Object { '{0} ({1})' -f $_.Label, $_.ManualReview }) -join '; ')))
    }
    else {
        'Manual-review burden is not concentrated in a single workload.'
    }
    $strongestEvidenceNote = if (@($strongestAutomatedWorkload).Count -gt 0) {
        ('Strongest automated evidence currently sits in {0} at {1}/100 against an internal target baseline of {2}/100.' -f $strongestAutomatedWorkload[0].Label, $strongestAutomatedWorkload[0].CurrentScore, $targetBaselineScore)
    }
    else {
        'No workload returned enough automated controls to support a comparative posture signal in this run.'
    }

    $executiveMessageItems = @(
        @($themeItems) +
        @($highestRiskWorkloadNote) +
        @($manualReviewHotspotNote) +
        @($strongestEvidenceNote)
    ) | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } | Select-Object -Unique | Select-Object -First 6

    $priorityActionRecords = @(
        $findingRecords |
            Where-Object {
                ($_.Status -eq 'Failed' -and $_.ScoreEligibility -eq 'Scored') -or
                ($_.Status -eq 'Review' -and $_.Severity -in @('Critical', 'High', 'Medium'))
            } |
            Sort-Object -Property `
            @{ Expression = { $severityRank[[string]$_.Severity] }; Descending = $true }, `
            @{ Expression = { $statusPriority[[string]$_.Status] }; Descending = $true }, `
            @{ Expression = { [string]$_.Title }; Descending = $false } |
            Select-Object -First 5
    )
    $priorityActionsHtml = if (@($priorityActionRecords).Count -gt 0) {
        '<ul class="hotspot-list">{0}</ul>' -f ((@($priorityActionRecords) | ForEach-Object {
                    '<li><strong>{0}</strong> <span class="muted-text">({1} | {2} | {3})</span></li>' -f `
                        (ConvertTo-ReportHtmlText ([string]$_.Title)), `
                        (ConvertTo-ReportHtmlText ([string]$_.Source)), `
                        (ConvertTo-ReportHtmlText ([string]$_.Severity)), `
                        (ConvertTo-ReportHtmlText ([string]$_.OwnerHint))
                }) -join '')
    }
    else {
        "<p class='muted-text'>No failed automated controls or high-priority review items are currently concentrated enough to create a short priority list.</p>"
    }

    $severityChartSvg = New-ReportDonutChartSvg -AriaLabel ([string]$ReportConfig.ChartSeverityTitle) -Items @(
        foreach ($severityName in @($severityOrder)) {
            $count = @($findingRecords | Where-Object { $_.Severity -eq $severityName }).Count
            if ($count -le 0) { continue }
            [pscustomobject]@{
                Label        = $severityName
                Value        = $count
                DisplayValue = '{0} finding(s)' -f $count
                Color        = $severityColorMap[$severityName]
            }
        }
    )
    $assuranceCompositionSvg = New-ReportDonutChartSvg -AriaLabel ([string]$ReportConfig.ChartAssuranceTitle) -Items @(
        if (@($automatedFindingRecords).Count -gt 0) {
            [pscustomobject]@{ Label = 'Automated controls'; Value = @($automatedFindingRecords).Count; DisplayValue = '{0} scored finding(s)' -f @($automatedFindingRecords).Count; Color = 'var(--chart-pass)' }
        }
        if ($manualReviewCount -gt 0) {
            [pscustomobject]@{ Label = 'Manual review'; Value = $manualReviewCount; DisplayValue = '{0} review item(s)' -f $manualReviewCount; Color = 'var(--chart-review)' }
        }
        if ($advisoryCount -gt 0) {
            [pscustomobject]@{ Label = 'Advisory'; Value = $advisoryCount; DisplayValue = '{0} advisory item(s)' -f $advisoryCount; Color = 'var(--brand)' }
        }
        if ($informationalCount -gt 0) {
            [pscustomobject]@{ Label = 'Informational'; Value = $informationalCount; DisplayValue = '{0} informational item(s)' -f $informationalCount; Color = 'var(--chart-na)' }
        }
    )
    $workloadChartSvg = New-ReportHorizontalBarChartSvg -AriaLabel ([string]$ReportConfig.ChartWorkloadTitle) -Items @(
        foreach ($workloadItem in @($workloadDashboardItems)) {
            [pscustomobject]@{
                Label        = $workloadItem.Label
                Value        = [double]$workloadItem.Total
                DisplayValue = '{0} finding(s)' -f [int]$workloadItem.Total
                Color        = 'var(--chart-accent)'
            }
        }
    ) -ChartWidth 560 -LeftMargin 192 -RightMargin 56 -RowHeight 62 -TopMargin 26 -TrackHeight 20 -LabelFontSize 14 -ValueFontSize 14
    $workloadHotspotChartSvg = New-ReportHorizontalBarChartSvg -AriaLabel ([string]$ReportConfig.ChartHotspotTitle) -Items @(
        foreach ($workloadItem in @($workloadDashboardItems | Sort-Object -Property @{ Expression = { [int]$_.HotspotValue }; Descending = $true }, @{ Expression = { [string]$_.Label }; Descending = $false })) {
            [pscustomobject]@{
                Label        = $workloadItem.Label
                Value        = [double]$workloadItem.HotspotValue
                DisplayValue = if ($workloadItem.HotspotValue -gt 0) { '{0} priority' -f $workloadItem.HotspotValue } else { '0' }
                Color        = 'var(--chart-fail)'
            }
        }
    )
    $manualReviewBurdenSvg = New-ReportHorizontalBarChartSvg -AriaLabel ([string]$ReportConfig.ChartManualReviewBurdenTitle) -Items @(
        foreach ($workloadItem in @($workloadDashboardItems | Sort-Object -Property @{ Expression = { [int]$_.ManualReview }; Descending = $true }, @{ Expression = { [string]$_.Label }; Descending = $false })) {
            [pscustomobject]@{
                Label        = $workloadItem.Label
                Value        = [double]$workloadItem.ManualReview
                DisplayValue = if ($workloadItem.ManualReview -gt 0) { '{0} review item(s)' -f $workloadItem.ManualReview } else { '0' }
                Color        = 'var(--chart-review)'
            }
        }
    )
    $radarChartSvg = New-ReportRadarChartSvg -AriaLabel ([string]$ReportConfig.ChartRadarTitle) -Items @(
        foreach ($workloadItem in @($workloadDashboardItems)) {
            [pscustomobject]@{
                Label   = $workloadItem.Label
                Current = $workloadItem.CurrentScore
                Target  = $workloadItem.TargetScore
            }
        }
    )

    $overviewRowsHtml = & $renderOverviewRows -Records @($findingRecords)
    $automatedOverviewRowsHtml = & $renderOverviewRows -Records @($automatedFindingRecords)
    $consultantOverviewRowsHtml = & $renderOverviewRows -Records @($consultantReviewFindingRecords)

    $pillarChartSvg = if (-not $scorePublishable) {
        New-ReportEmptyChartSvg -AriaLabel ([string]$ReportConfig.ChartPillarTitle) -Height 72 -Message ([string]$ReportConfig.ScoreNotPublishableLabel)
    }
    elseif (@($pillarScoreItems).Count -gt 0) {
        New-ReportHorizontalBarChartSvg -AriaLabel ([string]$ReportConfig.ChartPillarTitle) -Items @(
            foreach ($pillarScore in @($pillarScoreItems)) {
                $pillarName = [string](Get-ReportPropertyValue -Object $pillarScore -Name 'Pillar')
                if ([string]::IsNullOrWhiteSpace($pillarName)) { $pillarName = 'Unmapped' }

                $possible = 0
                $score = 0
                try { $possible = [int](Get-ReportPropertyValue -Object $pillarScore -Name 'Possible') } catch { $possible = 0 }
                try { $score = [int](Get-ReportPropertyValue -Object $pillarScore -Name 'Score') } catch { $score = 0 }

                [pscustomobject]@{
                    Label        = $pillarName
                    Value        = if ($possible -gt 0) { $score } else { 0 }
                    DisplayValue = if ($possible -gt 0) { "$score / 100" } else { $ReportConfig.NotAssessedLabel }
                    Color        = switch ([string](Get-ReportPropertyValue -Object $pillarScore -Name 'CoverageStatus')) {
                        'Partial' { 'var(--chart-review)' }
                        'NotAssessed' { 'var(--chart-na)' }
                        default { 'var(--chart-pass)' }
                    }
                }
            }
        )
    }
    else {
        New-ReportEmptyChartSvg -AriaLabel ([string]$ReportConfig.ChartPillarTitle) -Height 72 -Message ([string]$ReportConfig.NotAssessedLabel)
    }

    $coverageListItems = New-Object System.Collections.Generic.List[string]
    if (@($executionFailureEngines).Count -gt 0) {
        $coverageListItems.Add(('Execution failures: {0}' -f (@($executionFailureEngines) -join ', ')))
    }
    if (@($partialEvidenceEngines).Count -gt 0) {
        $coverageListItems.Add(('Partial evidence engines: {0}' -f (@($partialEvidenceEngines) -join ', ')))
    }
    if (@($manualReviewLimitedEngines).Count -gt 0) {
        $coverageListItems.Add(('Manual-review-limited engines: {0}' -f (@($manualReviewLimitedEngines) -join ', ')))
    }
    if ($coverageBlockingFindingCount -gt 0) {
        $coverageListItems.Add(('Coverage-blocking findings: {0}' -f [string]$coverageBlockingFindingCount))
    }
    if (@($manualReviewHeavyPillars).Count -gt 0) {
        $coverageListItems.Add(('{0}: {1}' -f [string]$ReportConfig.ManualReviewHeavyLabel, (@($manualReviewHeavyPillars) -join ', ')))
    }
    foreach ($warning in @($coverageWarnings)) {
        if (-not [string]::IsNullOrWhiteSpace([string]$warning)) {
            $coverageListItems.Add([string]$warning)
        }
    }

    foreach ($failureText in @($coverageFailureTexts)) {
        if (-not [string]::IsNullOrWhiteSpace([string]$failureText)) {
            $coverageListItems.Add([string]$failureText)
        }
    }
    $assessmentDependenciesHtml = if (@($assessmentDependencies).Count -gt 0) {
        '<ul>{0}</ul>' -f ((@($assessmentDependencies) | ForEach-Object {
                    $area = [string](Get-ReportPropertyValue -Object $_ -Name 'Area')
                    $description = [string](Get-ReportPropertyValue -Object $_ -Name 'Description')
                    if ([string]::IsNullOrWhiteSpace($area)) {
                        '<li>{0}</li>' -f (ConvertTo-ReportHtmlText $description)
                    }
                    else {
                        '<li><strong>{0}:</strong> {1}</li>' -f (ConvertTo-ReportHtmlText $area), (ConvertTo-ReportHtmlText $description)
                    }
                }) -join '')
    }
    else {
        "<p class='muted-text'>No assessment dependency metadata was recorded for this run.</p>"
    }
    $runtimeDiagnosticsRowsHtml = @(
        foreach ($engineResult in @($engineResults)) {
            $engineName = [string](Get-ReportPropertyValue -Object $engineResult -Name 'EngineName')
            if ([string]::IsNullOrWhiteSpace($engineName)) {
                $engineName = 'Unknown engine'
            }

            $durationMs = 0
            try { $durationMs = [int](Get-ReportPropertyValue -Object $engineResult -Name 'DurationMs') } catch { $durationMs = 0 }
            @"
<tr>
  <td>$(ConvertTo-ReportHtmlText $engineName)</td>
  <td>$(ConvertTo-ReportHtmlText ([string](Get-ReportPropertyValue -Object $engineResult -Name 'ChildProcessState')))</td>
  <td>$durationMs</td>
  <td>$([int](Get-ReportPropertyValue -Object $engineResult -Name 'FindingCountReturned'))</td>
  <td>$(if (ConvertTo-ReportBooleanFlag -Value (Get-ReportPropertyValue -Object $engineResult -Name 'ManualReviewLimited') -Default $false) { 'Yes' } else { 'No' })</td>
  <td>$(@(Get-ReportUniqueTextArray -Items (Get-ReportPropertyValue -Object $engineResult -Name 'Warnings')).Count)</td>
  <td>$(@(ConvertTo-ReportObjectArray -InputObject (Get-ReportPropertyValue -Object $engineResult -Name 'Failures')).Count)</td>
</tr>
"@
        }
    ) -join ''
    $plannerItems = @(
        foreach ($record in @($findingRecords)) {
            [pscustomobject]@{
                Id             = $record.Id
                Title          = $record.Title
                Severity       = $record.Severity
                Status         = $record.Status
                Category       = $record.Category
                OwnerHint      = $record.OwnerHint
                Pillar         = $record.Pillar
                Source         = $record.Source
                RemediationKey = [string](Get-ReportPropertyValue -Object $record.Finding -Name 'RemediationKey')
                WhyItMatters   = $record.WhyItMatters
                Selectable     = [bool]$record.IsSelectable
            }
        }
    )

    $severityOptionsHtml = '<option value="">{0}</option>{1}' -f `
        (ConvertTo-ReportHtmlText ([string]$ReportConfig.AllSeveritiesLabel)), `
        ((@($severityOrder | Where-Object { $_ -in @($findingRecords.Severity) }) | ForEach-Object {
            "<option value='{0}'>{1}</option>" -f (ConvertTo-ReportHtmlText (ConvertTo-ReportSlug $_)), (ConvertTo-ReportHtmlText $_)
        }) -join '')

    $statusOptionsHtml = '<option value="">{0}</option>{1}' -f `
        (ConvertTo-ReportHtmlText ([string]$ReportConfig.AllStatusesLabel)), `
        ((@($statusOrder | Where-Object { $_ -in @($findingRecords.Status) }) | ForEach-Object {
            "<option value='{0}'>{1}</option>" -f (ConvertTo-ReportHtmlText (ConvertTo-ReportSlug $_)), (ConvertTo-ReportHtmlText $statusLabels[$_])
        }) -join '')

    $categoryOptionsHtml = '<option value="">{0}</option>{1}' -f `
        (ConvertTo-ReportHtmlText ([string]$ReportConfig.AllCategoriesLabel)), `
        ((@($findingRecords | Select-Object -ExpandProperty Category | Sort-Object -Unique) | ForEach-Object {
            "<option value='{0}'>{1}</option>" -f (ConvertTo-ReportHtmlText (ConvertTo-ReportSlug $_)), (ConvertTo-ReportHtmlText $_)
        }) -join '')

    $pillarOptionsHtml = '<option value="">{0}</option>{1}' -f `
        (ConvertTo-ReportHtmlText ([string]$ReportConfig.AllPillarsLabel)), `
        ((@($findingRecords | Select-Object -ExpandProperty Pillar | Sort-Object -Unique) | ForEach-Object {
            "<option value='{0}'>{1}</option>" -f (ConvertTo-ReportHtmlText (ConvertTo-ReportSlug $_)), (ConvertTo-ReportHtmlText $_)
        }) -join '')

    $reportConfigJson = (($ReportConfig | ConvertTo-Json -Compress) -replace '</', '<\/')
    $plannerItemsJson = (($plannerItems | ConvertTo-Json -Depth 8 -Compress) -replace '</', '<\/')
    $plannerStorageKeyJson = (ConvertTo-Json -InputObject ("m365-assessment-planner:{0}" -f $tenantId) -Compress)
    $filterStorageKeyJson = (ConvertTo-Json -InputObject ("m365-assessment-filters:{0}" -f $tenantId) -Compress)
    $themeStorageKeyJson = (ConvertTo-Json -InputObject 'consultim-it-report-theme' -Compress)
    $plannerFileStemJson = (ConvertTo-Json -InputObject ("Consultim-IT-O365-Action-Plan-{0}" -f ($tenantName -replace '[^\w\-]+', '-')) -Compress)
    $jsonHref = if ([string]::IsNullOrWhiteSpace($JsonDownloadLink)) { '' } else { [System.Uri]::EscapeUriString($JsonDownloadLink) }
    $jsonLabel = [string]$ReportConfig.DownloadJsonLabel
    $effectiveWorkbookExportMode = if ($PSBoundParameters.ContainsKey('WorkbookExportMode') -and -not [string]::IsNullOrWhiteSpace([string]$WorkbookExportMode)) {
        $WorkbookExportMode
    }
    else {
        [string](Get-ReportPropertyValue -Object $normalizedWorkbookExportResult -Name 'ExportMode')
    }
    if ([string]::IsNullOrWhiteSpace($effectiveWorkbookExportMode)) {
        $effectiveWorkbookExportMode = 'NotAvailable'
    }
    $artifactHref = if ([string]::IsNullOrWhiteSpace($WorkbookDownloadLink)) { '' } else { [System.Uri]::EscapeUriString($WorkbookDownloadLink) }
    $artifactLabel = switch ($effectiveWorkbookExportMode) {
        'Workbook' { [string]$ReportConfig.DownloadWorkbookLabel }
        'CsvFallback' { [string]$ReportConfig.DownloadSummaryCsvLabel }
        default { '' }
    }
    if ($isNonDeliverable -or [string]::IsNullOrWhiteSpace($artifactLabel)) {
        $artifactHref = ''
    }

    $runStateListItems = New-Object System.Collections.Generic.List[string]
    $runStateListItems.Add(('{0}: {1}' -f [string]$ReportConfig.ExecutionModeLabel, $executionMode))
    $runStateListItems.Add(('{0}: {1}' -f [string]$ReportConfig.RunStatusLabel, $runStatus))
    $runStateListItems.Add(('{0}: {1}' -f [string]$ReportConfig.DeliverableStateLabel, $(if ($clientDeliverableReady) { 'Ready' } elseif ($consultantDraftReady) { 'Consultant draft only' } elseif ($deliverableReady -and $allowHtmlDelivery) { 'Ready with cautions' } else { 'Not deliverable' })))
    $runStateListItems.Add(('{0}: {1}' -f [string]$ReportConfig.ReadinessStateLabel, $readinessState))
    if (@($executionFailureEngines).Count -gt 0) {
        $runStateListItems.Add(('Execution failures: {0}' -f (@($executionFailureEngines) -join ', ')))
    }
    if (@($partialEvidenceEngines).Count -gt 0) {
        $runStateListItems.Add(('Partial evidence engines: {0}' -f (@($partialEvidenceEngines) -join ', ')))
    }
    if (@($manualReviewLimitedEngines).Count -gt 0) {
        $runStateListItems.Add(('Manual-review-limited engines: {0}' -f (@($manualReviewLimitedEngines) -join ', ')))
    }
    if ($coverageBlockingFindingCount -gt 0) {
        $runStateListItems.Add(('Coverage-blocking findings: {0}' -f [string]$coverageBlockingFindingCount))
    }
    foreach ($reason in @($scoreWithheldReasons)) {
        if (-not [string]::IsNullOrWhiteSpace([string]$reason)) {
            $runStateListItems.Add([string]$reason)
        }
    }
    foreach ($reason in @($readinessReasons)) {
        if (-not [string]::IsNullOrWhiteSpace([string]$reason)) {
            $runStateListItems.Add([string]$reason)
        }
    }
    foreach ($failureText in @($coverageFailureTexts)) {
        if (-not [string]::IsNullOrWhiteSpace([string]$failureText)) {
            $runStateListItems.Add([string]$failureText)
        }
    }

    $runBannerHtml = if ($isNonDeliverable) {
        @"
<div class="coverage-banner coverage-banner-critical">
  <div>
    <h3>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.NonDeliverableTitle))</h3>
    <p>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.NonDeliverableText))</p>
  </div>
  <ul class='coverage-list'>$((@($runStateListItems | Select-Object -Unique) | ForEach-Object { '<li>{0}</li>' -f (ConvertTo-ReportHtmlText ([string]$_)) }) -join '')</ul>
</div>
"@
    }
    elseif ($isConsultantDraft) {
        @"
<div class="coverage-banner coverage-banner-warning">
  <div>
    <h3>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.ConsultantDraftTitle))</h3>
    <p>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.ConsultantDraftText))</p>
  </div>
  <ul class='coverage-list'>$((@($runStateListItems | Select-Object -Unique) | ForEach-Object { '<li>{0}</li>' -f (ConvertTo-ReportHtmlText ([string]$_)) }) -join '')</ul>
</div>
"@
    }
    elseif ($runStatus -eq 'CompletedWithCoverageGaps') {
        @"
<div class="coverage-banner coverage-banner-warning">
  <div>
    <h3>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.DegradedRunTitle))</h3>
    <p>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.DegradedRunText))</p>
  </div>
  <ul class='coverage-list'>$((@($runStateListItems | Select-Object -Unique) | ForEach-Object { '<li>{0}</li>' -f (ConvertTo-ReportHtmlText ([string]$_)) }) -join '')</ul>
</div>
"@
    }
    else {
        ''
    }

    $coverageBannerHtml = if ($isNonDeliverable) {
        @"
<div class="coverage-banner coverage-banner-critical">
  <div>
    <h3>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.ScoreNotPublishableLabel))</h3>
    <p>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.ScoreWithheldText))</p>
  </div>
  $(if ($runStateListItems.Count -gt 0) {
      "<ul class='coverage-list'>{0}</ul>" -f ((@($runStateListItems | Select-Object -Unique) | ForEach-Object { '<li>{0}</li>' -f (ConvertTo-ReportHtmlText ([string]$_)) }) -join '')
  })
</div>
"@
    }
    elseif ($coverageIncomplete) {
        @"
<div class="coverage-banner coverage-banner-warning">
  <div>
    <h3>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.CoverageIncompleteLabel))</h3>
    <p>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.CoverageIncompleteText))</p>
  </div>
  $(if ($coverageListItems.Count -gt 0) {
      "<ul class='coverage-list'>{0}</ul>" -f ((@($coverageListItems | Select-Object -Unique) | ForEach-Object { '<li>{0}</li>' -f (ConvertTo-ReportHtmlText ([string]$_)) }) -join '')
  })
</div>
"@
    }
    else {
        @"
<div class="coverage-banner coverage-banner-ok">
  <div>
    <h3>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.CoverageStatusTitle))</h3>
    <p>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.CoverageCompleteText))</p>
  </div>
</div>
"@
    }

    $scoreCardHtml = if (-not $scorePublishable) {
        @"
<div class="metric-card metric-card-muted">
  <div class="metric-value">$(ConvertTo-ReportHtmlText ([string]$ReportConfig.ScoreNotPublishableLabel))</div>
  <div class="metric-label">$(ConvertTo-ReportHtmlText ([string]$ReportConfig.PostureScoreLabel))</div>
  <p class="metric-note">$(ConvertTo-ReportHtmlText ([string]$ReportConfig.ScoreWithheldText))</p>
  $(if (@($scoreWithheldReasons).Count -gt 0) { "<ul class='coverage-list'>{0}</ul>" -f ((@($scoreWithheldReasons) | ForEach-Object { '<li>{0}</li>' -f (ConvertTo-ReportHtmlText ([string]$_)) }) -join '') })
</div>
"@
    }
    elseif ($posturePossible -gt 0 -and -not $coverageIncomplete -and -not [string]::IsNullOrWhiteSpace($postureOverall)) {
        @"
<div class="metric-card metric-card-score">
  <div class="metric-value">$(ConvertTo-ReportHtmlText $postureOverall)<span class="metric-denom">/100</span></div>
  <div class="metric-label">$(ConvertTo-ReportHtmlText ([string]$ReportConfig.PostureScoreLabel))</div>
</div>
"@
    }
    elseif ($posturePossible -gt 0) {
        @"
<div class="metric-card metric-card-muted">
  <div class="metric-value">$(ConvertTo-ReportHtmlText ([string]$ReportConfig.PartialLabel))</div>
  <div class="metric-label">$(ConvertTo-ReportHtmlText ([string]$ReportConfig.PostureScoreLimitedLabel))</div>
  <p class="metric-note">$(ConvertTo-ReportHtmlText ([string]$ReportConfig.CoverageIncompleteText))</p>
</div>
"@
    }
    else {
        @"
<div class="metric-card metric-card-muted">
  <div class="metric-value">$(ConvertTo-ReportHtmlText ([string]$ReportConfig.NotAssessedLabel))</div>
  <div class="metric-label">$(ConvertTo-ReportHtmlText ([string]$ReportConfig.PostureScoreLabel))</div>
</div>
"@
    }

    $weightedPointsText = if (-not $scorePublishable) {
        [string]$ReportConfig.ScoreNotPublishableLabel
    }
    elseif ($posturePossible -gt 0) {
        '{0} / {1}' -f $postureEarned, $posturePossible
    }
    else {
        [string]$ReportConfig.NotAssessedLabel
    }
    $primaryDomainDisplay = if ([string]::IsNullOrWhiteSpace($tenantDomain)) { '-' } else { $tenantDomain }
    $executiveSummaryText = if ($isNonDeliverable) {
        'This HTML is a diagnostic assessment artifact. Review coverage failures and score withholding details before sharing it externally.'
    }
    elseif ($isConsultantDraft) {
        'This run is suitable for consultant-led review and client discussion prep. The automated workload posture score is publishable, but consultant-review burden remains high enough that the output should be validated before it is treated as a final client deliverable.'
    }
    elseif ($coverageIncomplete) {
        'This run completed with degraded coverage. Use the findings for triage and follow-up, not as a clean assurance statement.'
    }
    else {
        'This run produced a structured automated workload posture summary for Exchange Online, SharePoint Online, Microsoft Teams, and Defender for Office 365. Consultant-review items remain visible as follow-up validation work rather than scored automated control failures in this Office 365 report.'
    }
    $internalBadgeHtml = if ($isNonDeliverable) {
        "<span class='internal-badge'>{0}</span>" -f (ConvertTo-ReportHtmlText ([string]$ReportConfig.InternalUseOnlyLabel))
    }
    elseif ($isConsultantDraft) {
        "<span class='internal-badge consultant-badge'>{0}</span>" -f (ConvertTo-ReportHtmlText ([string]$ReportConfig.ConsultantDraftBadgeLabel))
    }
    elseif ($clientDeliverableReady) {
        "<span class='internal-badge client-deliverable-badge'>{0}</span>" -f (ConvertTo-ReportHtmlText ([string]$ReportConfig.ClientDeliverableBadgeLabel))
    }
    else {
        ''
    }
    $diagnosticSectionBannerHtml = if ($isNonDeliverable) {
        @"
<div class="diagnostic-watermark">
  <strong>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.DiagnosticWatermarkLabel)):</strong>
  $(ConvertTo-ReportHtmlText ([string]$ReportConfig.DiagnosticWatermarkText))
</div>
"@
    }
    else {
        ''
    }
    $coverageStatusMetricValue = if ($coverageIncomplete) { [string]$ReportConfig.PartialLabel } elseif ($isConsultantDraft) { [string]$ReportConfig.ManualReviewTrackLabel } else { [string]$ReportConfig.AssessedLabel }
    $coverageStatusMetricNote = if ($coverageIncomplete) { [string]$ReportConfig.CoverageIncompleteText } elseif ($isConsultantDraft) { [string]$ReportConfig.ConsultantDraftText } else { [string]$ReportConfig.CoverageCompleteText }
    $pillarChartNoteHtml = if (-not $scorePublishable) {
        "<p class='chart-note'>{0}</p>" -f (ConvertTo-ReportHtmlText ([string]$ReportConfig.ScoreWithheldText))
    }
    elseif ($isConsultantDraft) {
        "<p class='chart-note'>Manual-review-heavy pillars reduce assurance confidence even though the score is publishable. Use pillar scores with consultant validation.</p>"
    }
    elseif ($coverageIncomplete) {
        "<p class='chart-note'>{0}</p>" -f (ConvertTo-ReportHtmlText ([string]$ReportConfig.ChartCoverageNote))
    }
    else {
        ''
    }
    $readinessStateDisplay = switch ($readinessState) {
        'InternalDiagnostic' { 'Internal diagnostic' }
        'ConsultantDraft' { 'Consultant draft' }
        'ClientDeliverable' { 'Client deliverable' }
        default { if ([string]::IsNullOrWhiteSpace([string]$readinessState)) { 'Not specified' } else { [string]$readinessState } }
    }
    $heroScoreValue = if (-not $scorePublishable) {
        [string]$ReportConfig.ScoreNotPublishableLabel
    }
    elseif ($posturePossible -gt 0 -and -not [string]::IsNullOrWhiteSpace($postureOverall)) {
        '{0}/100' -f $postureOverall
    }
    else {
        [string]$ReportConfig.NotAssessedLabel
    }
    $heroScoreNote = if (-not $scorePublishable) {
        [string]$ReportConfig.ScoreWithheldText
    }
    elseif ($isConsultantDraft) {
        'Automated controls were collected successfully, but this score still requires consultant interpretation because review-oriented burden remains high.'
    }
    elseif ($coverageIncomplete) {
        [string]$ReportConfig.CoverageIncompleteText
    }
    else {
        'Automated workload posture reflects score-eligible controls with direct or strongly defensible evidence.'
    }
    $readinessReasonHtml = if (@($readinessReasons).Count -gt 0) {
        '<ul class="hotspot-list">{0}</ul>' -f ((@($readinessReasons | Select-Object -First 4) | ForEach-Object { '<li>{0}</li>' -f (ConvertTo-ReportHtmlText ([string]$_)) }) -join '')
    }
    else {
        '<p class="muted-text">No additional readiness qualifiers were recorded for this run.</p>'
    }
    $kpiCardsHtml = @(
        @(
            [pscustomobject]@{
                CssClass = 'metric-card metric-card-score metric-card-hero'
                Value    = $heroScoreValue
                Label    = [string]$ReportConfig.PostureScoreLabel
                Note     = $weightedPointsText
            }
            [pscustomobject]@{
                CssClass = 'metric-card metric-card-highlight'
                Value    = $readinessStateDisplay
                Label    = 'Readiness state'
                Note     = if ($clientDeliverableReady) { 'Suitable for client delivery.' } elseif ($isConsultantDraft) { 'Consultant validation still required.' } else { 'Diagnostic or limited-delivery state.' }
            }
            [pscustomobject]@{
                CssClass = 'metric-card'
                Value    = [string]$failCount
                Label    = 'Failed scored controls'
                Note     = 'Automated controls currently failing.'
            }
            [pscustomobject]@{
                CssClass = 'metric-card'
                Value    = [string]$highCriticalFindingCount
                Label    = 'High / Critical findings'
                Note     = 'Failed, review, or error findings in the top severity bands.'
            }
            [pscustomobject]@{
                CssClass = 'metric-card'
                Value    = [string]$manualReviewCount
                Label    = 'Manual-review findings'
                Note     = 'Findings that require consultant validation or context review.'
            }
            [pscustomobject]@{
                CssClass = 'metric-card'
                Value    = $highestRiskWorkloadLabel
                Label    = 'Highest risk concentration'
                Note     = $highestRiskWorkloadNote
            }
            [pscustomobject]@{
                CssClass = 'metric-card'
                Value    = [string]$priorityRemediationCount
                Label    = 'Priority remediation items'
                Note     = 'Failed controls and high-severity review items requiring near-term attention.'
            }
        ) | ForEach-Object {
            @"
<div class="$(ConvertTo-ReportHtmlText ([string]$_.CssClass))">
  <div class="metric-value">$(ConvertTo-ReportHtmlText ([string]$_.Value))</div>
  <div class="metric-label">$(ConvertTo-ReportHtmlText ([string]$_.Label))</div>
  <p class="metric-note">$(ConvertTo-ReportHtmlText ([string]$_.Note))</p>
</div>
"@
        }
    ) -join ''
    $executiveMessagesHtml = if (@($executiveMessageItems).Count -gt 0) {
        '<ul class="hotspot-list">{0}</ul>' -f ((@($executiveMessageItems) | ForEach-Object { '<li>{0}</li>' -f (ConvertTo-ReportHtmlText ([string]$_)) }) -join '')
    }
    else {
        "<p class='muted-text'>No executive message items were generated for this run.</p>"
    }
    $sectionedFindingsHtml = @(
        foreach ($sectionName in @($sectionOrder)) {
            $sectionItems = @($findingRecords | Where-Object { $_.Section -eq $sectionName })
            $sectionItemHtml = @(
                foreach ($record in @($sectionItems)) {
                    $plannerToggle = if ((-not $isNonDeliverable) -and $record.IsSelectable) {
                        '<label class="planner-toggle"><input type="checkbox" class="planner-checkbox" data-finding-id="{0}" /><span>{1}</span></label>' -f `
                            (ConvertTo-ReportHtmlText $record.Id), `
                            (ConvertTo-ReportHtmlText ([string]$ReportConfig.PlannerPlanLabel))
                    }
                    else {
                        ''
                    }

                    @"
<article class="section-finding" data-section-item data-finding-id="$(ConvertTo-ReportHtmlText $record.Id)" data-search="$(ConvertTo-ReportHtmlText $record.SearchText)" data-severity="$(ConvertTo-ReportHtmlText $record.SeveritySlug)" data-status="$(ConvertTo-ReportHtmlText $record.StatusSlug)" data-category="$(ConvertTo-ReportHtmlText $record.CategorySlug)" data-pillar="$(ConvertTo-ReportHtmlText $record.PillarSlug)" data-source="$(ConvertTo-ReportHtmlText $record.SourceSlug)" data-coveragegap="$([string]$record.IsCoverageGap.ToString().ToLowerInvariant())">
  <div class="section-finding-main">
    <div class="section-finding-title-row">
      <a class="section-finding-link" href="#detail-$(ConvertTo-ReportHtmlText $record.Id)">$(ConvertTo-ReportHtmlText $record.Id)</a>
      <span class="badge badge-severity badge-$(ConvertTo-ReportHtmlText $record.SeveritySlug)">$(ConvertTo-ReportHtmlText $record.Severity)</span>
      <span class="badge badge-status badge-$(ConvertTo-ReportHtmlText $record.StatusSlug)">$(ConvertTo-ReportHtmlText $record.Status)</span>
      <span class="badge badge-coverage $(ConvertTo-ReportHtmlText $record.Coverage.CssClass)">$(ConvertTo-ReportHtmlText $record.Coverage.Label)</span>
    </div>
    <h4><a href="#detail-$(ConvertTo-ReportHtmlText $record.Id)">$(ConvertTo-ReportHtmlText $record.Title)</a></h4>
    <p class="section-finding-meta"><strong>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.CategoryLabel)):</strong> $(ConvertTo-ReportHtmlText $record.Category) | <strong>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.PillarLabel)):</strong> $(ConvertTo-ReportHtmlText $record.Pillar) | <strong>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.OwnerHintLabel)):</strong> $(ConvertTo-ReportHtmlText $record.OwnerHint) | <strong>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.SourceLabel)):</strong> $(ConvertTo-ReportHtmlText $record.Source)</p>
  </div>
  <div class="section-finding-actions">
    $plannerToggle
  </div>
</article>
"@
                }
            )

            @"
<section class="finding-section-group" data-section-group="$(ConvertTo-ReportHtmlText $sectionName)">
  <div class="section-group-header">
    <div>
      <h3>$(ConvertTo-ReportHtmlText $sectionName)</h3>
      <p>$(ConvertTo-ReportHtmlText $sectionDescriptions[$sectionName])</p>
    </div>
    <div class="section-group-stats">
      <span class="section-group-count-label">$(ConvertTo-ReportHtmlText ([string]$ReportConfig.SectionCountLabel))</span>
      <span class="section-group-count" data-section-count>@($sectionItems).Count</span>
    </div>
  </div>
  <div class="section-group-body">
    $(if (@($sectionItemHtml).Count -gt 0) { $sectionItemHtml -join '' })
    <p class="section-empty" data-section-empty $(if (@($sectionItemHtml).Count -gt 0) { 'hidden' })>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.SectionEmptyLabel))</p>
  </div>
</section>
"@
        }
    ) -join ''

    $detailCardsHtml = @(
        foreach ($sectionName in @($sectionOrder)) {
            $sectionItems = @($findingRecords | Where-Object { $_.Section -eq $sectionName })
            if (@($sectionItems).Count -eq 0) { continue }

            $sectionCards = @(
                foreach ($record in @($sectionItems)) {
                    $remediationHow = @(ConvertTo-ReportObjectArray -InputObject (Get-ReportPropertyValue -Object $record.Remediation -Name 'How'))
                    $remediationValidate = @(ConvertTo-ReportObjectArray -InputObject (Get-ReportPropertyValue -Object $record.Remediation -Name 'Validate'))
                    $remediationReferences = @(ConvertTo-ReportObjectArray -InputObject (Get-ReportPropertyValue -Object $record.Remediation -Name 'References'))
                    $remediationWhat = [string](Get-ReportPropertyValue -Object $record.Remediation -Name 'What')
                    $remediationWhy = [string](Get-ReportPropertyValue -Object $record.Remediation -Name 'Why')

                    $howHtml = if (@($remediationHow).Count -gt 0) {
                        '<ul>{0}</ul>' -f ((@($remediationHow) | ForEach-Object { '<li>{0}</li>' -f (ConvertTo-ReportHtmlText ([string]$_)) }) -join '')
                    } else { '<p>None noted.</p>' }
                    $validateHtml = if (@($remediationValidate).Count -gt 0) {
                        '<ul>{0}</ul>' -f ((@($remediationValidate) | ForEach-Object { '<li>{0}</li>' -f (ConvertTo-ReportHtmlText ([string]$_)) }) -join '')
                    } else { '<p>None noted.</p>' }
                    $referencesHtml = if (@($remediationReferences).Count -gt 0) {
                        '<ul>{0}</ul>' -f ((@($remediationReferences) | ForEach-Object { '<li>{0}</li>' -f (ConvertTo-ReportHtmlText ([string]$_)) }) -join '')
                    } else { '<p>None noted.</p>' }
                    $affectedObjectsHtml = if (@($record.AffectedObjects).Count -gt 0) {
                        '<ul class="affected-list">{0}</ul>' -f ((@($record.AffectedObjects) | ForEach-Object { '<li>{0}</li>' -f (ConvertTo-ReportHtmlText ([string]$_)) }) -join '')
                    } else { '<p class="muted-text">{0}</p>' -f (ConvertTo-ReportHtmlText ([string]$ReportConfig.NoSpecificObjectsLabel)) }
                    $coverageNoteHtml = if (-not [string]::IsNullOrWhiteSpace([string]$record.Coverage.Note)) {
                        '<p class="coverage-note"><strong>{0}:</strong> {1}</p>' -f `
                            (ConvertTo-ReportHtmlText ([string]$ReportConfig.CoverageLabel)), `
                            (ConvertTo-ReportHtmlText ([string]$record.Coverage.Note))
                    } else { '' }
                    $plannerCardToggle = if ((-not $isNonDeliverable) -and $record.IsSelectable) {
                        '<label class="planner-toggle planner-toggle-card"><input type="checkbox" class="planner-checkbox" data-finding-id="{0}" /><span>{1}</span></label>' -f `
                            (ConvertTo-ReportHtmlText $record.Id), `
                            (ConvertTo-ReportHtmlText ([string]$ReportConfig.PlannerCheckboxLabel))
                    } else { '' }
                    $evidenceJson = ConvertTo-Json -InputObject $record.Finding.Evidence -Depth 12
                    $evidenceInfo = $record.EvidenceInfo
                    $evidenceMetaChips = @(
                        '<span class="meta-chip"><strong>{0}:</strong> {1}</span>' -f `
                            (ConvertTo-ReportHtmlText ([string]$ReportConfig.CoverageStateLabel)), `
                            (ConvertTo-ReportHtmlText ([string]$evidenceInfo.CoverageStateLabel))
                        '<span class="meta-chip"><strong>{0}:</strong> {1}</span>' -f `
                            (ConvertTo-ReportHtmlText ([string]$ReportConfig.EvidenceQualityLabel)), `
                            (ConvertTo-ReportHtmlText ([string]$evidenceInfo.EvidenceQualityLabel))
                        '<span class="meta-chip"><strong>{0}:</strong> {1}</span>' -f `
                            (ConvertTo-ReportHtmlText ([string]$ReportConfig.EvidenceSourceLabel)), `
                            (ConvertTo-ReportHtmlText ([string]$evidenceInfo.EvidenceSourceLabel))
                    )
                    if ($evidenceInfo.BetaEvidenceDetected) {
                        $evidenceMetaChips += '<span class="meta-chip meta-chip-warning"><strong>{0}:</strong> {1}</span>' -f `
                            (ConvertTo-ReportHtmlText ([string]$ReportConfig.BetaEvidenceLabel)), `
                            (ConvertTo-ReportHtmlText 'Uses beta endpoint evidence')
                    }
                    if (-not [string]::IsNullOrWhiteSpace([string]$evidenceInfo.ProxyEvidenceNote)) {
                        $evidenceMetaChips += '<span class="meta-chip meta-chip-warning"><strong>{0}:</strong> {1}</span>' -f `
                            (ConvertTo-ReportHtmlText ([string]$ReportConfig.ProxyEvidenceLabel)), `
                            (ConvertTo-ReportHtmlText 'Proxy-derived signal')
                    }

                    $evidenceNarrativeItems = @()
                    if ($evidenceInfo.ManualReviewRequired -and -not [string]::IsNullOrWhiteSpace([string]$evidenceInfo.ManualReviewNote)) {
                        $evidenceNarrativeItems += '<li><strong>{0}:</strong> {1}</li>' -f `
                            (ConvertTo-ReportHtmlText ([string]$ReportConfig.ManualReviewNoteLabel)), `
                            (ConvertTo-ReportHtmlText ([string]$evidenceInfo.ManualReviewNote))
                    }
                    if (-not [string]::IsNullOrWhiteSpace([string]$evidenceInfo.ProxyEvidenceNote)) {
                        $evidenceNarrativeItems += '<li><strong>{0}:</strong> {1}</li>' -f `
                            (ConvertTo-ReportHtmlText ([string]$ReportConfig.ProxyEvidenceLabel)), `
                            (ConvertTo-ReportHtmlText ([string]$evidenceInfo.ProxyEvidenceNote))
                    }
                    foreach ($betaNote in @($evidenceInfo.BetaEvidenceNotes)) {
                        $evidenceNarrativeItems += '<li><strong>{0}:</strong> {1}</li>' -f `
                            (ConvertTo-ReportHtmlText ([string]$ReportConfig.BetaEvidenceLabel)), `
                            (ConvertTo-ReportHtmlText ([string]$betaNote))
                    }
                    if (@($evidenceInfo.SourceCommands).Count -gt 0) {
                        $evidenceNarrativeItems += '<li><strong>{0}:</strong> {1}</li>' -f `
                            (ConvertTo-ReportHtmlText ([string]$ReportConfig.SourceCommandLabel)), `
                            (ConvertTo-ReportHtmlText ((@($evidenceInfo.SourceCommands) -join ', ')))
                    }
                    if (@($evidenceInfo.SourceApis).Count -gt 0) {
                        $evidenceNarrativeItems += '<li><strong>{0}:</strong> {1}</li>' -f `
                            (ConvertTo-ReportHtmlText ([string]$ReportConfig.SourceApiLabel)), `
                            (ConvertTo-ReportHtmlText ((@($evidenceInfo.SourceApis) -join ', ')))
                    }
                    if (-not [string]::IsNullOrWhiteSpace([string]$evidenceInfo.CollectionTimestampUtc)) {
                        $evidenceNarrativeItems += '<li><strong>{0}:</strong> {1}</li>' -f `
                            (ConvertTo-ReportHtmlText ([string]$ReportConfig.CollectionTimestampLabel)), `
                            (ConvertTo-ReportHtmlText ([string]$evidenceInfo.CollectionTimestampUtc))
                    }
                    foreach ($failureText in @($evidenceInfo.CoverageFailureTexts)) {
                        $evidenceNarrativeItems += '<li><strong>{0}:</strong> {1}</li>' -f `
                            (ConvertTo-ReportHtmlText ([string]$ReportConfig.CoverageFailuresLabel)), `
                            (ConvertTo-ReportHtmlText ([string]$failureText))
                    }
                    foreach ($warningText in @($evidenceInfo.CollectionWarnings)) {
                        $evidenceNarrativeItems += '<li><strong>{0}:</strong> {1}</li>' -f `
                            (ConvertTo-ReportHtmlText ([string]$ReportConfig.CollectionWarningsLabel)), `
                            (ConvertTo-ReportHtmlText ([string]$warningText))
                    }

                    $evidenceSummaryHtml = @"
<section class="evidence-summary-block">
  <h4>Assessment Evidence</h4>
  <div class="metadata-row">$($evidenceMetaChips -join '')</div>
  $(if (@($evidenceNarrativeItems).Count -gt 0) { "<ul class='evidence-note-list'>{0}</ul>" -f (($evidenceNarrativeItems) -join '') } else { "<p class='muted-text'>No additional evidence metadata was recorded for this finding.</p>" })
</section>
"@

                    @"
<article class="detail-card" id="detail-$(ConvertTo-ReportHtmlText $record.Id)" data-detail-card data-finding-id="$(ConvertTo-ReportHtmlText $record.Id)" data-search="$(ConvertTo-ReportHtmlText $record.SearchText)" data-severity="$(ConvertTo-ReportHtmlText $record.SeveritySlug)" data-status="$(ConvertTo-ReportHtmlText $record.StatusSlug)" data-category="$(ConvertTo-ReportHtmlText $record.CategorySlug)" data-pillar="$(ConvertTo-ReportHtmlText $record.PillarSlug)" data-source="$(ConvertTo-ReportHtmlText $record.SourceSlug)" data-coveragegap="$([string]$record.IsCoverageGap.ToString().ToLowerInvariant())">
  <div class="detail-card-header">
    <div>
      <div class="detail-card-kicker">$(ConvertTo-ReportHtmlText $record.Id)</div>
      <h3>$(ConvertTo-ReportHtmlText $record.Title)</h3>
    </div>
    <div class="detail-card-actions">
      $plannerCardToggle
    </div>
  </div>
  <div class="metadata-row">
    <span class="badge badge-severity badge-$(ConvertTo-ReportHtmlText $record.SeveritySlug)">$(ConvertTo-ReportHtmlText $record.Severity)</span>
    <span class="badge badge-status badge-$(ConvertTo-ReportHtmlText $record.StatusSlug)">$(ConvertTo-ReportHtmlText $record.Status)</span>
    <span class="badge badge-coverage $(ConvertTo-ReportHtmlText $record.Coverage.CssClass)">$(ConvertTo-ReportHtmlText $record.Coverage.Label)</span>
    <span class="meta-chip"><strong>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.CategoryLabel)):</strong> $(ConvertTo-ReportHtmlText $record.Category)</span>
    <span class="meta-chip"><strong>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.PillarLabel)):</strong> $(ConvertTo-ReportHtmlText $record.Pillar)</span>
    <span class="meta-chip"><strong>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.SourceLabel)):</strong> $(ConvertTo-ReportHtmlText $record.Source)</span>
    <span class="meta-chip"><strong>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.OwnerHintLabel)):</strong> $(ConvertTo-ReportHtmlText $record.OwnerHint)</span>
  </div>
  $coverageNoteHtml
  <div class="detail-grid">
    <section>
      <h4>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.WhyItMattersLabel))</h4>
      <p>$(ConvertTo-ReportHtmlText $record.WhyItMatters)</p>
    </section>
    <section>
      <h4>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.AffectedObjectsLabel))</h4>
      $affectedObjectsHtml
    </section>
  </div>
  $evidenceSummaryHtml
  <section class="remediation-block">
    <h4>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.RemediationTitle))</h4>
    <p><strong>What:</strong> $(ConvertTo-ReportHtmlText $remediationWhat)</p>
    <p><strong>Why:</strong> $(ConvertTo-ReportHtmlText $remediationWhy)</p>
    <div class="remediation-columns">
      <div><h5>How</h5>$howHtml</div>
      <div><h5>Validate</h5>$validateHtml</div>
      <div><h5>References</h5>$referencesHtml</div>
    </div>
  </section>
  <details class="evidence-block">
    <summary>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.TechnicalEvidenceLabel))</summary>
    <pre class="evidence-pre">$(ConvertTo-ReportHtmlText $evidenceJson)</pre>
  </details>
</article>
"@
                }
            ) -join ''

            @"
<section class="detail-section">
  <div class="detail-section-header">
    <h3>$(ConvertTo-ReportHtmlText $sectionName)</h3>
    <p>$(ConvertTo-ReportHtmlText $sectionDescriptions[$sectionName])</p>
  </div>
  <div class="detail-card-list">
    $sectionCards
  </div>
</section>
"@
        }
    ) -join ''

    $htmlHead = @"
<!DOCTYPE html>
<html lang="en" data-theme="light">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.PageTitle))</title>
  <script>
    (function () {
      try {
        var memoryStore = window.__consultimItReportMemoryStore;
        if (!memoryStore || typeof memoryStore !== 'object' || (typeof Map !== 'undefined' && memoryStore instanceof Map)) {
          memoryStore = {};
          window.__consultimItReportMemoryStore = memoryStore;
        }
        var theme = null;
        try {
          theme = localStorage.getItem('consultim-it-report-theme');
        } catch (storageError) {
          theme = Object.prototype.hasOwnProperty.call(memoryStore, 'consultim-it-report-theme')
            ? memoryStore['consultim-it-report-theme']
            : null;
        }
        document.documentElement.setAttribute('data-theme', theme === 'dark' ? 'dark' : 'light');
      } catch (error) {
        document.documentElement.setAttribute('data-theme', 'light');
      }
    })();
  </script>
  <style>
    :root {
      --bg: #f3f6fb; --surface: #ffffff; --surface-2: #f8fafc; --surface-3: #eef3f8;
      --border: #d5deea; --text: #122033; --text-muted: #4f6177; --text-subtle: #6e7f93;
      --brand: #0f4c81; --brand-soft: #e8f0f7; --shadow: 0 18px 48px rgba(15, 23, 42, 0.08);
      --chart-track: #e5ecf4; --chart-accent: #1d6aa8; --chart-fail: #b42318; --chart-review: #b76e00;
      --chart-pass: #1f8a4c; --chart-error: #7c3f99; --chart-na: #7b8797;
      --badge-fail-bg: #fef3f2; --badge-fail-text: #b42318; --badge-review-bg: #fff7ed; --badge-review-text: #b45309;
      --badge-pass-bg: #ecfdf3; --badge-pass-text: #166534; --badge-error-bg: #f5f3ff; --badge-error-text: #7c3f99;
      --badge-na-bg: #f1f5f9; --badge-na-text: #64748b;
    }
    html[data-theme='dark'] {
      --bg: #08111f; --surface: #0e1726; --surface-2: #131f31; --surface-3: #1a2940; --border: #24364e;
      --text: #e5edf7; --text-muted: #c4d2e3; --text-subtle: #9bb0c8; --brand: #72a9d9; --brand-soft: #11243a;
      --shadow: 0 24px 54px rgba(2, 6, 23, 0.35); --chart-track: #24364e; --chart-accent: #72a9d9;
      --chart-fail: #ff8a80; --chart-review: #f4b362; --chart-pass: #72d59a; --chart-error: #d2a2ff; --chart-na: #92a3b8;
      --badge-fail-bg: rgba(180, 35, 24, 0.18); --badge-fail-text: #ffb4ad; --badge-review-bg: rgba(183, 110, 0, 0.2); --badge-review-text: #ffd39c;
      --badge-pass-bg: rgba(31, 138, 76, 0.2); --badge-pass-text: #a6efc0; --badge-error-bg: rgba(124, 63, 153, 0.22); --badge-error-text: #e4c7ff;
      --badge-na-bg: rgba(123, 135, 151, 0.2); --badge-na-text: #d0dae6;
    }
    * { box-sizing: border-box; } html { scroll-behavior: smooth; }
    body { margin: 0; background: var(--bg); color: var(--text); font-family: "Segoe UI", "Helvetica Neue", Arial, sans-serif; line-height: 1.55; }
    a { color: var(--brand); text-decoration: none; } a:hover { text-decoration: underline; } img { max-width: 100%; display: block; }
    h1, h2, h3, h4, h5 { margin: 0; color: var(--text); } p { margin: 0; } ul { margin: 0.5rem 0 0.5rem 1.25rem; }
    table { width: 100%; border-collapse: collapse; } th, td { padding: 0.8rem 0.9rem; border-bottom: 1px solid var(--border); vertical-align: top; text-align: left; }
    th { font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--text-subtle); background: var(--surface-3); } tbody tr:hover { background: var(--surface-2); }
    [hidden] { display: none !important; }
    .page-shell { max-width: 1520px; margin: 0 auto; padding: 1.2rem 1.2rem 3rem; }
    .toolbar { display: flex; justify-content: space-between; align-items: center; gap: 1rem; flex-wrap: wrap; position: sticky; top: 0; z-index: 20; background: color-mix(in srgb, var(--bg) 92%, transparent); backdrop-filter: blur(8px); padding: 0.85rem 0 1rem; margin-bottom: 0.75rem; }
    .toolbar-brand { display: flex; align-items: center; gap: 0.8rem; color: var(--text-muted); font-size: 0.9rem; }
    .toolbar-actions, .planner-actions { display: flex; gap: 0.65rem; flex-wrap: wrap; }
    .toolbar-btn, .toolbar-link, .planner-btn { border: 1px solid var(--border); background: var(--surface); color: var(--text); border-radius: 999px; padding: 0.65rem 0.95rem; cursor: pointer; font: inherit; box-shadow: var(--shadow); }
    .toolbar-link { display: inline-flex; align-items: center; }
    .planner-layout { display: grid; grid-template-columns: minmax(0, 1fr); gap: 1rem; align-items: start; }
    .report-shell { display: grid; gap: 1rem; }
    .card, .planner-panel, .section-finding, .detail-card, .appendix-card, .finding-section-group { background: var(--surface); border: 1px solid var(--border); border-radius: 18px; box-shadow: var(--shadow); }
    .card, .planner-panel, .appendix-card, .finding-section-group, .detail-card { padding: 1.25rem; }
    .planner-panel h2 { margin-bottom: 0.85rem; font-size: 1.1rem; }
    .planner-stats, .appendix-grid, .chart-grid, .detail-grid, .remediation-columns { display: grid; gap: 0.9rem; }
    .planner-stats { grid-template-columns: repeat(2, minmax(0, 1fr)); margin-bottom: 1rem; }
    .planner-stat { border: 1px solid var(--border); border-radius: 14px; padding: 0.9rem; background: var(--surface-2); }
    .planner-stat-value { display: block; font-size: 1.7rem; font-weight: 700; line-height: 1.05; } .planner-stat-label { display: block; margin-top: 0.25rem; font-size: 0.82rem; color: var(--text-subtle); }
    .planner-owner-list { margin: 0.55rem 0 0 1.1rem; padding: 0; } .planner-empty, .empty-state, .muted-text { margin-top: 0.55rem; color: var(--text-subtle); font-style: italic; }
    .internal-badge { display: inline-flex; align-items: center; border-radius: 999px; padding: 0.28rem 0.7rem; background: #7f1d1d; color: #fff7f7; font-size: 0.76rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.06em; }
    .diagnostic-watermark { margin-bottom: 0.9rem; border-radius: 14px; border: 1px dashed #f87171; background: rgba(254, 242, 242, 0.85); color: #7f1d1d; padding: 0.8rem 0.95rem; font-size: 0.9rem; } html[data-theme='dark'] .diagnostic-watermark { background: rgba(127, 29, 29, 0.28); color: #fecaca; border-color: rgba(248, 113, 113, 0.55); }
    .cover-card { padding: 1.65rem; } .brand-strip, .brand-block, .section-header, .section-group-header, .detail-card-header, .section-finding, .report-footer, .toolbar { display: flex; }
    .brand-strip, .section-header, .section-group-header, .detail-card-header, .section-finding, .report-footer, .toolbar { justify-content: space-between; gap: 1rem; flex-wrap: wrap; align-items: flex-start; }
    .brand-block { gap: 1rem; align-items: center; } .brand-logo, .brand-mark { width: 86px; height: 86px; border-radius: 16px; background: var(--brand-soft); border: 1px solid var(--border); }
    .brand-logo { object-fit: contain; padding: 0.7rem; } .brand-mark { display: grid; place-items: center; color: var(--brand); font-weight: 700; text-align: center; padding: 0.6rem; }
    .brand-meta { display: grid; gap: 0.35rem; } .brand-name, .detail-card-kicker { color: var(--brand); font-weight: 700; letter-spacing: 0.03em; }
    .cover-title { font-size: clamp(1.7rem, 3vw, 2.5rem); line-height: 1.15; } .cover-subtitle, .section-header p, .section-group-header p, .section-finding-meta, .detail-section-header p, .chart-note { color: var(--text-muted); }
    .cover-grid, .metrics-grid, .filters-grid { display: grid; gap: 0.8rem; } .cover-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); margin-top: 1rem; }
    .cover-meta-card, .metric-card, .chart-card, .note-card { border: 1px solid var(--border); border-radius: 16px; padding: 1rem; background: var(--surface-2); }
    .cover-meta-card strong, .metric-label, .section-group-count-label, .filter-field label, .toggle-group legend { display: block; font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--text-subtle); }
    .positioning-note, .coverage-note, .coverage-banner { border-radius: 16px; border: 1px solid var(--border); background: var(--surface-2); padding: 1rem; }
    .coverage-banner-ok { background: #ecfdf3; border-color: #86efac; color: #166534; } html[data-theme='dark'] .coverage-banner-ok { background: rgba(22, 101, 52, 0.22); color: #bbf7d0; border-color: rgba(134, 239, 172, 0.3); }
    .coverage-banner-critical { background: #fef2f2; border-color: #fca5a5; color: #991b1b; } html[data-theme='dark'] .coverage-banner-critical { background: rgba(153, 27, 27, 0.25); color: #fecaca; border-color: rgba(252, 165, 165, 0.3); }
    .coverage-banner-warning { background: #fff7ed; border-color: #fed7aa; color: #9a3412; } html[data-theme='dark'] .coverage-banner-warning { background: rgba(154, 52, 18, 0.22); color: #ffd0b0; border-color: rgba(254, 215, 170, 0.3); }
    .coverage-list { margin-top: 0.75rem; padding-left: 1.15rem; } .metrics-grid { grid-template-columns: repeat(5, minmax(0, 1fr)); margin-bottom: 1rem; }
    .metric-card-score { background: color-mix(in srgb, var(--brand-soft) 85%, white); } .metric-card-muted { background: var(--surface-3); }
    .metric-value { font-size: 2rem; font-weight: 700; line-height: 1.05; } .metric-denom { font-size: 1rem; font-weight: 500; } .metric-note { margin-top: 0.45rem; color: var(--text-muted); font-size: 0.9rem; }
    .executive-summary-metrics { margin-bottom: 1.1rem; }
    .executive-summary-metrics .metric-card { padding: 1.05rem; }
    .executive-summary-metrics .metric-value { font-size: 2.15rem; }
    .summary-grid { display: grid; grid-template-columns: minmax(0, 1.15fr) minmax(0, 0.85fr); gap: 1rem; align-items: start; } .chart-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    .executive-summary-grid { grid-template-columns: minmax(0, 1.3fr) minmax(300px, 0.8fr); gap: 1.15rem; align-items: stretch; }
    .executive-chart-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 1.1rem; align-items: stretch; }
    .executive-chart-card { display: flex; flex-direction: column; gap: 0; padding: 1.15rem; min-width: 0; }
    .executive-chart-card-severity { min-height: 300px; }
    .executive-chart-card-workload { min-height: 320px; }
    .executive-chart-card-radar { min-height: 400px; grid-column: 1 / -1; }
    .chart-card h3 { font-size: 1.05rem; margin-bottom: 0.25rem; }
    .executive-chart-card h3 { font-size: 1.14rem; margin-bottom: 0.35rem; }
    .chart-subtitle { margin-bottom: 0.65rem; color: var(--text-muted); font-size: 0.88rem; }
    .executive-chart-card .chart-subtitle { margin-bottom: 0.8rem; font-size: 0.93rem; line-height: 1.45; }
    .executive-chart-card .chart-note { margin-top: 0.8rem; font-size: 0.88rem; }
    .executive-chart-card .legend-item { font-size: 0.9rem; }
    .chart-svg { width: 100%; height: auto; display: block; } .chart-legend { display: flex; flex-wrap: wrap; gap: 0.55rem 0.8rem; margin-top: 0.75rem; } .legend-item { display: inline-flex; align-items: center; gap: 0.4rem; color: var(--text-muted); font-size: 0.86rem; } .legend-swatch { width: 12px; height: 12px; border-radius: 4px; display: inline-block; }
    .executive-chart-card-severity .chart-svg { min-height: 280px; }
    .executive-chart-card-workload .chart-svg { min-height: 300px; }
    .executive-chart-card-radar .chart-svg { min-height: 380px; }
    .hotspot-list { margin: 0.7rem 0 0 1.1rem; padding: 0; display: grid; gap: 0.4rem; }
    .filters-grid { grid-template-columns: 2fr repeat(4, 1fr); margin-bottom: 0.85rem; } .filter-field { display: grid; gap: 0.35rem; }
    .filter-field input, .filter-field select { width: 100%; border-radius: 12px; border: 1px solid var(--border); background: var(--surface); color: var(--text); padding: 0.75rem 0.8rem; font: inherit; }
    .toggle-row { display: flex; justify-content: space-between; gap: 0.8rem; align-items: center; flex-wrap: wrap; margin-top: 0.45rem; } .toggle-group { border: 0; padding: 0; margin: 0; display: flex; gap: 1rem; flex-wrap: wrap; align-items: center; }
    .toggle-item, .planner-toggle, .planner-inline { display: inline-flex; align-items: center; gap: 0.45rem; font-size: 0.9rem; color: var(--text-muted); } .toggle-item input, .planner-toggle input, .planner-inline input { width: 1rem; height: 1rem; }
    .overview-table-wrapper { overflow-x: auto; border: 1px solid var(--border); border-radius: 16px; } .overview-title-cell { display: grid; gap: 0.35rem; }
    .badge, .meta-chip { display: inline-flex; align-items: center; gap: 0.35rem; border-radius: 999px; padding: 0.28rem 0.6rem; font-size: 0.76rem; font-weight: 600; }
    .meta-chip { border: 1px solid var(--border); background: var(--surface); color: var(--text-muted); font-size: 0.82rem; }
    .badge-severity.badge-critical, .badge-status.badge-error, .coverage-incomplete { background: var(--badge-error-bg); color: var(--badge-error-text); }
    .badge-severity.badge-high, .badge-status.badge-failed { background: var(--badge-fail-bg); color: var(--badge-fail-text); }
    .badge-severity.badge-medium, .badge-status.badge-review, .coverage-manualreview { background: var(--badge-review-bg); color: var(--badge-review-text); }
    .badge-severity.badge-low, .badge-status.badge-passed, .coverage-assessed { background: var(--badge-pass-bg); color: var(--badge-pass-text); }
    .badge-severity.badge-informational, .badge-status.badge-notapplicable, .coverage-notapplicable { background: var(--badge-na-bg); color: var(--badge-na-text); }
    .internal-badge.consultant-badge { background: #fffbeb; color: #9a3412; border-color: #fed7aa; }
    .internal-badge.client-deliverable-badge { background: #ecfdf3; color: #166534; border-color: #86efac; }
    html[data-theme='dark'] .internal-badge.consultant-badge { background: rgba(154, 52, 18, 0.22); color: #ffd0b0; border-color: rgba(254, 215, 170, 0.3); }
    html[data-theme='dark'] .internal-badge.client-deliverable-badge { background: rgba(22, 101, 52, 0.28); color: #bbf7d0; border-color: rgba(134, 239, 172, 0.3); }
    .section-group-stats { min-width: 128px; border: 1px solid var(--border); border-radius: 14px; padding: 0.7rem 0.9rem; background: var(--surface-2); text-align: right; }
    .section-group-count { display: block; margin-top: 0.2rem; font-size: 1.4rem; font-weight: 700; }
    .section-finding + .section-finding, .finding-section-group + .finding-section-group, .detail-section + .detail-section { margin-top: 0.8rem; } .section-finding-main, .detail-card-list { display: grid; gap: 0.35rem; }
    .section-finding-title-row, .metadata-row { display: flex; gap: 0.45rem; flex-wrap: wrap; align-items: center; margin-bottom: 0.35rem; } .section-finding-link { font-weight: 700; letter-spacing: 0.03em; }
    .detail-card-kicker { font-size: 0.8rem; text-transform: uppercase; margin-bottom: 0.35rem; } .detail-card h3 { font-size: 1.2rem; line-height: 1.25; }
    .detail-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); margin-bottom: 1rem; } .remediation-block { border-top: 1px solid var(--border); padding-top: 1rem; } .remediation-block > p { margin-top: 0.45rem; } .remediation-columns { grid-template-columns: repeat(3, minmax(0, 1fr)); margin-top: 0.9rem; }
    .affected-list { margin-top: 0.35rem; padding-left: 1.1rem; } .evidence-summary-block, .evidence-block { margin-top: 1rem; border-top: 1px solid var(--border); padding-top: 1rem; } .evidence-block summary { cursor: pointer; color: var(--brand); font-weight: 600; }
    .evidence-note-list { margin-top: 0.65rem; padding-left: 1.1rem; } .meta-chip-warning { background: var(--badge-review-bg); color: var(--badge-review-text); }
    .evidence-pre { margin-top: 0.75rem; padding: 0.9rem; border-radius: 14px; background: var(--surface-2); border: 1px solid var(--border); color: var(--text); overflow-x: auto; white-space: pre-wrap; word-break: break-word; font-size: 0.8rem; }
    .appendix-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); } .report-footer { margin-top: 0.5rem; padding: 1.1rem 1.2rem; border-radius: 18px; background: var(--surface); border: 1px solid var(--border); color: var(--text-muted); }
    .status-failed, .sev-high, .sev-critical { color: var(--badge-fail-text); } .status-review, .sev-medium { color: var(--badge-review-text); } .status-passed, .sev-low { color: var(--badge-pass-text); } .status-error { color: var(--badge-error-text); } .status-notapplicable, .sev-informational { color: var(--badge-na-text); }
    @media screen and (min-width: 1220px) { .planner-layout { grid-template-columns: minmax(0, 1fr) 320px; } .planner-panel { position: sticky; top: 5.2rem; } }
    @media screen and (max-width: 1100px) { .metrics-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); } .summary-grid, .chart-grid, .appendix-grid, .detail-grid, .remediation-columns, .filters-grid, .cover-grid { grid-template-columns: 1fr; } }
    @media screen and (max-width: 760px) { .page-shell { padding-left: 0.75rem; padding-right: 0.75rem; } .metrics-grid, .filters-grid { grid-template-columns: 1fr; } .brand-strip, .brand-block, .section-header, .section-group-header, .detail-card-header, .section-finding, .report-footer, .toolbar { flex-direction: column; align-items: flex-start; } th, td { padding: 0.7rem; } }
    @media screen and (max-width: 1360px) { .executive-summary-grid { grid-template-columns: 1fr; } }
    @media screen and (max-width: 1100px) { .executive-chart-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
    @media screen and (max-width: 860px) { .executive-chart-grid { grid-template-columns: 1fr; } .executive-chart-card-radar { grid-column: auto; min-height: 360px; } .executive-chart-card-severity { min-height: 280px; } .executive-chart-card-workload { min-height: 300px; } .executive-chart-card-severity .chart-svg { min-height: 260px; } .executive-chart-card-workload .chart-svg { min-height: 280px; } .executive-chart-card-radar .chart-svg { min-height: 340px; } }
    @media print {
      :root { --bg: #ffffff; --surface: #ffffff; --surface-2: #ffffff; --surface-3: #f8fafc; --border: #d5deea; --text: #122033; --text-muted: #4f6177; --text-subtle: #6e7f93; --brand: #0f4c81; --brand-soft: #e8f0f7; --shadow: none; --chart-track: #e5ecf4; --chart-accent: #1d6aa8; --chart-fail: #b42318; --chart-review: #b76e00; --chart-pass: #1f8a4c; --chart-error: #7c3f99; --chart-na: #7b8797; }
      @page { margin: 0.6in; }
      body { background: #ffffff !important; color: #122033 !important; font-size: 11pt; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
      .toolbar, .filters-shell, .planner-panel, .planner-toggle, .planner-inline, .detail-card-actions, .section-finding-actions { display: none !important; }
      .card, .planner-stat, .appendix-card, .section-finding, .finding-section-group, .detail-card, .coverage-banner, .metric-card, .cover-meta-card, .positioning-note { box-shadow: none !important; background: #ffffff !important; }
      .planner-layout { display: block; } .detail-card, .finding-section-group, .appendix-card, .chart-card { break-inside: avoid; page-break-inside: avoid; } a { color: #122033 !important; text-decoration: none !important; } tbody tr:hover { background: transparent; }
    }
  </style>
</head>
<body>
  <div class="page-shell">
    <div class="toolbar">
      <div class="toolbar-brand">
        <strong>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.BrandName))</strong>
        <span>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.HeaderTitle))</span>
        $internalBadgeHtml
      </div>
      <div class="toolbar-actions">
        <button type="button" class="toolbar-btn" id="themeToggle">$(ConvertTo-ReportHtmlText ([string]$ReportConfig.ThemeToggleDarkLabel))</button>
        <button type="button" class="toolbar-btn" id="resetFiltersButton">$(ConvertTo-ReportHtmlText ([string]$ReportConfig.ResetFiltersLabel))</button>
        $(if (-not [string]::IsNullOrWhiteSpace($jsonHref)) { "<a class='toolbar-link' href='{0}' download>{1}</a>" -f $jsonHref, (ConvertTo-ReportHtmlText $jsonLabel) })
        $(if (-not [string]::IsNullOrWhiteSpace($artifactHref)) { "<a class='toolbar-link' href='{0}' download>{1}</a>" -f $artifactHref, (ConvertTo-ReportHtmlText $artifactLabel) })
      </div>
    </div>

    <div class="planner-layout">
      <div class="report-shell">
        $runBannerHtml
"@

    $methodologyText = if ($isNonDeliverable) {
        'This diagnostic HTML reflects a point-in-time internal run with score publication withheld or deliverable gates unmet. Use it to review findings, coverage limits, and next collection actions rather than as a client-ready posture statement.'
    }
    elseif ($isConsultantDraft) {
        'This consultant-draft HTML reflects a point-in-time Office 365 workload assessment where automated controls were successfully collected, but manual-review burden remains significant. Use it to structure client discussions and consultant follow-up rather than as an unattended final deliverable.'
    }
    else {
        [string]$ReportConfig.MethodologyText
    }
    $differentialText = if ($isNonDeliverable) {
        'Collection depth can vary by licensing, permissions, runtime health, and downstream Microsoft API behavior. In this diagnostic mode, withheld-score and partial-evidence conditions are rendered explicitly so coverage gaps remain visible without overstating posture.'
    }
    elseif ($isConsultantDraft) {
        'Collection depth can still vary by licensing, permissions, runtime health, and tenant configuration context. In consultant-draft mode, manual-review-heavy workloads and pillars are rendered explicitly so consultants can separate deterministic controls from follow-up validation items.'
    }
    else {
        [string]$ReportConfig.DifferentialText
    }
    $footerText = if ($isNonDeliverable) {
        'Prepared as an internal diagnostic Office 365 security assessment assistance artifact by Consultim-IT.'
    }
    elseif ($isConsultantDraft) {
        'Prepared as a consultant-draft Office 365 security assessment assistance artifact by Consultim-IT.'
    }
    else {
        [string]$ReportConfig.FooterText
    }

    $htmlBody = @"
        <section class="card cover-card">
          <div class="brand-strip">
            <div class="brand-block">
              $(if (-not [string]::IsNullOrWhiteSpace($logoDataUri)) {
                  "<img class='brand-logo' src='{0}' alt='{1} logo' />" -f $logoDataUri, (ConvertTo-ReportHtmlText ([string]$ReportConfig.BrandName))
              } else {
                  "<div class='brand-mark'>{0}</div>" -f (ConvertTo-ReportHtmlText ([string]$ReportConfig.BrandName))
              })
              <div class="brand-meta">
                <div class="brand-name">$(ConvertTo-ReportHtmlText ([string]$ReportConfig.BrandName))</div>
                <h1 class="cover-title">$(ConvertTo-ReportHtmlText ([string]$ReportConfig.HeaderTitle))</h1>
                <p class="cover-subtitle">$(ConvertTo-ReportHtmlText ([string]$ReportConfig.HeaderSubtitle))</p>
                $internalBadgeHtml
              </div>
            </div>
            <div class="cover-meta-card">
              <strong>Generated</strong>
              <span>$(ConvertTo-ReportHtmlText ($reportTimestamp.ToString('dd MMM yyyy HH:mm'))) UTC</span>
            </div>
          </div>

          <div class="cover-grid">
            <div class="cover-meta-card"><strong>Tenant</strong><span>$(ConvertTo-ReportHtmlText $tenantName)</span></div>
            <div class="cover-meta-card"><strong>Primary Domain</strong><span>$(ConvertTo-ReportHtmlText $primaryDomainDisplay)</span></div>
            <div class="cover-meta-card"><strong>Tenant ID</strong><span>$(ConvertTo-ReportHtmlText $tenantId)</span></div>
            <div class="cover-meta-card"><strong>Website</strong><a href="$(ConvertTo-ReportHtmlText ([string]$ReportConfig.BrandWebsite))">$(ConvertTo-ReportHtmlText ([string]$ReportConfig.FooterWebsiteLabel))</a></div>
          </div>

          <div class="positioning-note">
            <strong>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.ScopeNoteLabel)):</strong>
            $(ConvertTo-ReportHtmlText ([string]$ReportConfig.ScopeNoteText))
          </div>
        </section>

        <section class="card">
          <div class="section-header">
            <div>
              <h2>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.ExecutiveSummaryTitle))</h2>
              <p>$(ConvertTo-ReportHtmlText $executiveSummaryText)</p>
            </div>
          </div>

          $diagnosticSectionBannerHtml
          $coverageBannerHtml

          <div class="metrics-grid executive-summary-metrics">
            <div class="metric-card"><div class="metric-value">$failCount</div><div class="metric-label">$(ConvertTo-ReportHtmlText ([string]$ReportConfig.FailedLabel))</div></div>
            <div class="metric-card"><div class="metric-value">$reviewCount</div><div class="metric-label">$(ConvertTo-ReportHtmlText ([string]$ReportConfig.ReviewLabel))</div></div>
            <div class="metric-card"><div class="metric-value">$passCount</div><div class="metric-label">$(ConvertTo-ReportHtmlText ([string]$ReportConfig.PassedLabel))</div></div>
            <div class="metric-card metric-card-muted">
              <div class="metric-value">$(ConvertTo-ReportHtmlText $coverageStatusMetricValue)</div>
              <div class="metric-label">$(ConvertTo-ReportHtmlText ([string]$ReportConfig.CoverageStatusTitle))</div>
              <p class="metric-note">$(ConvertTo-ReportHtmlText $coverageStatusMetricNote)</p>
            </div>
            $scoreCardHtml
          </div>

          <p class="chart-note"><strong>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.WeightedPointsLabel)):</strong> $(ConvertTo-ReportHtmlText $weightedPointsText)</p>

          <div class="summary-grid executive-summary-grid">
            <div class="chart-grid executive-chart-grid">
              <div class="chart-card executive-chart-card executive-chart-card-severity">
                <h3>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.ChartSeverityTitle))</h3>
                <p class="chart-subtitle">Visible findings grouped by severity for compact executive review.</p>
                $severityChartSvg
              </div>
              <div class="chart-card executive-chart-card executive-chart-card-workload">
                <h3>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.ChartWorkloadTitle))</h3>
                <p class="chart-subtitle">Finding distribution across Exchange Online, SharePoint Online, Teams, and Defender for Office 365.</p>
                $workloadChartSvg
              </div>
              <div class="chart-card executive-chart-card executive-chart-card-radar">
                <h3>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.ChartRadarTitle))</h3>
                <p class="chart-subtitle">Current workload posture compared with an internal target baseline.</p>
                $radarChartSvg
                <p class="chart-note">$(ConvertTo-ReportHtmlText ([string]$ReportConfig.ChartRadarNote))</p>
              </div>
            </div>
            <div class="note-card">
              <h3>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.KeyThemesTitle))</h3>
              <ul>
                $((@($themeItems) | ForEach-Object { '<li>{0}</li>' -f (ConvertTo-ReportHtmlText ([string]$_)) }) -join '')
              </ul>
              <div class="note-card" style="margin-top: 1rem;">
                <h3>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.ConsultantNoteTitle))</h3>
                <p>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.ConsultantNoteText))</p>
              </div>
            </div>
          </div>
        </section>

        <section class="card">
          <div class="section-header">
            <div>
              <h2>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.FindingsOverviewTitle))</h2>
              <p>Searchable and filterable findings overview for executive review, triage, and handoff.</p>
            </div>
          </div>
          $diagnosticSectionBannerHtml
          <div class="filters-shell">
            <div class="filters-grid">
              <div class="filter-field"><label for="searchInput">$(ConvertTo-ReportHtmlText ([string]$ReportConfig.SearchLabel))</label><input id="searchInput" type="search" placeholder="$(ConvertTo-ReportHtmlText ([string]$ReportConfig.SearchPlaceholder))" /></div>
              <div class="filter-field"><label for="severityFilter">$(ConvertTo-ReportHtmlText ([string]$ReportConfig.SeverityFilterLabel))</label><select id="severityFilter">$severityOptionsHtml</select></div>
              <div class="filter-field"><label for="statusFilter">$(ConvertTo-ReportHtmlText ([string]$ReportConfig.StatusFilterLabel))</label><select id="statusFilter">$statusOptionsHtml</select></div>
              <div class="filter-field"><label for="categoryFilter">$(ConvertTo-ReportHtmlText ([string]$ReportConfig.CategoryFilterLabel))</label><select id="categoryFilter">$categoryOptionsHtml</select></div>
              <div class="filter-field"><label for="pillarFilter">$(ConvertTo-ReportHtmlText ([string]$ReportConfig.PillarFilterLabel))</label><select id="pillarFilter">$pillarOptionsHtml</select></div>
            </div>
            <div class="toggle-row">
              <fieldset class="toggle-group">
                <legend>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.FiltersTitle))</legend>
                <label class="toggle-item"><input id="hidePassedToggle" type="checkbox" /> <span>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.HidePassedLabel))</span></label>
                <label class="toggle-item"><input id="selectedOnlyToggle" type="checkbox" /> <span>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.SelectedOnlyLabel))</span></label>
                <label class="toggle-item"><input id="errorsOnlyToggle" type="checkbox" /> <span>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.ErrorsOnlyLabel))</span></label>
              </fieldset>
            </div>
          </div>

          <div class="overview-table-wrapper">
            <table>
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Id</th>
                  <th>Title</th>
                  <th>Status</th>
                  <th>Category</th>
                  <th>Pillar</th>
                  <th>Owner Hint</th>
                  <th>Source</th>
                </tr>
              </thead>
              <tbody id="overviewTableBody">$overviewRowsHtml</tbody>
            </table>
          </div>
          <p class="empty-state" id="overviewEmptyState" hidden>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.OverviewEmptyLabel))</p>
        </section>

        <section class="card">
          <div class="section-header">
            <div>
              <h2>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.FindingsBySectionTitle))</h2>
              <p>Grouped findings ordered for consultant-led discussion and operational review.</p>
            </div>
          </div>
          $diagnosticSectionBannerHtml
          $sectionedFindingsHtml
        </section>

        <section class="card">
          <div class="section-header">
            <div>
              <h2>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.DetailedFindingsTitle))</h2>
              <p>Detailed finding cards with metadata, affected objects, remediation guidance, and collapsible technical evidence.</p>
            </div>
          </div>
          $diagnosticSectionBannerHtml
          <p class="empty-state" id="detailsEmptyState" hidden>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.DetailsEmptyLabel))</p>
          $detailCardsHtml
        </section>

        <section class="card">
          <div class="section-header">
            <div>
              <h2>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.AppendixTitle))</h2>
              <p>Methodology, permissions, and coverage context for consultant-led interpretation.</p>
            </div>
          </div>
          $diagnosticSectionBannerHtml
          <div class="appendix-grid">
            <div class="appendix-card">
              <h3>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.PermissionsTitle))</h3>
              $(if (@($permissionsUsed).Count -gt 0) { "<ul>{0}</ul>" -f ((@($permissionsUsed) | ForEach-Object { '<li>{0}</li>' -f (ConvertTo-ReportHtmlText ([string]$_)) }) -join '') } else { "<p class='muted-text'>Permission scope data was not available in the execution context.</p>" })
            </div>
            <div class="appendix-card"><h3>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.MethodologyTitle))</h3><p>$(ConvertTo-ReportHtmlText $methodologyText)</p></div>
            <div class="appendix-card"><h3>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.DifferentialTitle))</h3><p>$(ConvertTo-ReportHtmlText $differentialText)</p></div>
            <div class="appendix-card">
              <h3>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.DisclaimersTitle))</h3>
              <ul>
                <li>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.ScopeNoteText))</li>
                <li>Manual review findings should be validated with tenant context before they are treated as firm control conclusions.</li>
                <li>Error findings indicate incomplete evidence collection or runtime interruption and should be reviewed before executive assurance statements are made.</li>
                $(if ($isNonDeliverable) { "<li>{0}</li>" -f (ConvertTo-ReportHtmlText ([string]$ReportConfig.DiagnosticWatermarkText)) })
                $((@($coverageWarnings | Select-Object -Unique) | ForEach-Object { '<li>{0}</li>' -f (ConvertTo-ReportHtmlText ([string]$_)) }) -join '')
              </ul>
            </div>
          </div>
        </section>

        <footer class="report-footer">
          <div>$(ConvertTo-ReportHtmlText $footerText)</div>
          <div><a href="$(ConvertTo-ReportHtmlText ([string]$ReportConfig.BrandWebsite))">$(ConvertTo-ReportHtmlText ([string]$ReportConfig.FooterWebsiteLabel))</a></div>
        </footer>
      </div>

      <aside class="planner-panel" id="plannerPanel">
        <h2>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.PlannerTitle))</h2>
        $(if ($isNonDeliverable) { "<p class='muted-text'>{0}</p>" -f (ConvertTo-ReportHtmlText ([string]$ReportConfig.DiagnosticWatermarkText)) })
        <div class="planner-stats">
          <div class="planner-stat"><span class="planner-stat-value" id="plannerSelectedCount">0</span><span class="planner-stat-label">$(ConvertTo-ReportHtmlText ([string]$ReportConfig.PlannerSelectedLabel))</span></div>
          <div class="planner-stat"><span class="planner-stat-value" id="plannerSelectedHighCount">0</span><span class="planner-stat-label">$(ConvertTo-ReportHtmlText ([string]$ReportConfig.PlannerSelectedHighLabel))</span></div>
        </div>
        <div>
          <strong>$(ConvertTo-ReportHtmlText ([string]$ReportConfig.PlannerOwnersLabel))</strong>
          <ul class="planner-owner-list" id="plannerOwnerList"></ul>
          <p class="planner-empty" id="plannerOwnerEmpty">$(ConvertTo-ReportHtmlText ([string]$ReportConfig.PlannerEmptyLabel))</p>
        </div>
        <div class="planner-actions" $(if ($isNonDeliverable) { 'hidden' })>
          <button type="button" class="planner-btn" id="plannerExportCsv">$(ConvertTo-ReportHtmlText ([string]$ReportConfig.ExportCsvLabel))</button>
          <button type="button" class="planner-btn" id="plannerExportJson">$(ConvertTo-ReportHtmlText ([string]$ReportConfig.ExportJsonLabel))</button>
        </div>
      </aside>
    </div>
  </div>
"@

    $htmlScript = @"
  <script>
    const reportConfig = $reportConfigJson;
    const plannerItems = $plannerItemsJson;
    const plannerStorageKey = $plannerStorageKeyJson;
    const filterStorageKey = $filterStorageKeyJson;
    const themeStorageKey = $themeStorageKeyJson;
    const plannerFileStem = $plannerFileStemJson;
    const plannerItemMap = Object.fromEntries(plannerItems.map(item => [item.Id, item]));
    const memoryStore = (() => {
      const existingStore = window.__consultimItReportMemoryStore;
      if (typeof Map !== 'undefined' && existingStore instanceof Map) {
        return existingStore;
      }

      const map = new Map();
      if (existingStore && typeof existingStore === 'object') {
        Object.keys(existingStore).forEach(key => map.set(key, existingStore[key]));
      }

      window.__consultimItReportMemoryStore = map;
      return map;
    })();

    function safeGetItem(key) {
      try { return localStorage.getItem(key); } catch (error) { return memoryStore.has(key) ? memoryStore.get(key) : null; }
    }

    function safeSetItem(key, value) {
      try { localStorage.setItem(key, value); } catch (error) { memoryStore.set(key, value); }
    }

    function loadPlannerSelection() {
      try {
        const raw = safeGetItem(plannerStorageKey);
        if (!raw) { return []; }
        const parsed = JSON.parse(raw);
        if (!Array.isArray(parsed)) { return []; }
        return parsed.filter(id => typeof id === 'string' && plannerItemMap[id] && plannerItemMap[id].Selectable);
      } catch (error) {
        return [];
      }
    }

    function savePlannerSelection(selectedIds) {
      safeSetItem(plannerStorageKey, JSON.stringify(selectedIds));
    }

    function getSelectedPlannerItems() {
      return loadPlannerSelection().map(id => plannerItemMap[id]).filter(Boolean);
    }

    function syncPlannerCheckboxes(selectedIds) {
      const selectedSet = new Set(selectedIds);
      document.querySelectorAll('.planner-checkbox').forEach(checkbox => {
        checkbox.checked = selectedSet.has(checkbox.dataset.findingId);
      });
    }

    function updatePlannerSummary() {
      const selectedItems = getSelectedPlannerItems();
      const selectedHighCritical = selectedItems.filter(item => ['Critical', 'High'].includes(item.Severity)).length;
      const ownerHints = [...new Set(selectedItems.map(item => item.OwnerHint && item.OwnerHint.trim() ? item.OwnerHint.trim() : 'Unassigned'))].sort();
      document.getElementById('plannerSelectedCount').textContent = String(selectedItems.length);
      document.getElementById('plannerSelectedHighCount').textContent = String(selectedHighCritical);

      const ownerList = document.getElementById('plannerOwnerList');
      const ownerEmpty = document.getElementById('plannerOwnerEmpty');
      ownerList.innerHTML = '';

      if (selectedItems.length === 0) {
        ownerEmpty.textContent = reportConfig.PlannerEmptyLabel;
        ownerEmpty.hidden = false;
      } else if (ownerHints.length === 0) {
        ownerEmpty.textContent = reportConfig.PlannerOwnerEmptyLabel;
        ownerEmpty.hidden = false;
      } else {
        ownerEmpty.hidden = true;
        ownerHints.forEach(owner => {
          const li = document.createElement('li');
          li.textContent = owner;
          ownerList.appendChild(li);
        });
      }

      document.getElementById('plannerExportCsv').disabled = selectedItems.length === 0;
      document.getElementById('plannerExportJson').disabled = selectedItems.length === 0;
    }

    function loadFilterState() {
      try {
        const raw = safeGetItem(filterStorageKey);
        if (!raw) {
          return { search: '', severity: '', status: '', category: '', pillar: '', hidePassed: false, selectedOnly: false, errorsOnly: false };
        }
        const parsed = JSON.parse(raw);
        return {
          search: typeof parsed.search === 'string' ? parsed.search : '',
          severity: typeof parsed.severity === 'string' ? parsed.severity : '',
          status: typeof parsed.status === 'string' ? parsed.status : '',
          category: typeof parsed.category === 'string' ? parsed.category : '',
          pillar: typeof parsed.pillar === 'string' ? parsed.pillar : '',
          hidePassed: Boolean(parsed.hidePassed),
          selectedOnly: Boolean(parsed.selectedOnly),
          errorsOnly: Boolean(parsed.errorsOnly)
        };
      } catch (error) {
        return { search: '', severity: '', status: '', category: '', pillar: '', hidePassed: false, selectedOnly: false, errorsOnly: false };
      }
    }

    function saveFilterState(state) {
      safeSetItem(filterStorageKey, JSON.stringify(state));
    }

    function applyFilterControls(state) {
      document.getElementById('searchInput').value = state.search;
      document.getElementById('severityFilter').value = state.severity;
      document.getElementById('statusFilter').value = state.status;
      document.getElementById('categoryFilter').value = state.category;
      document.getElementById('pillarFilter').value = state.pillar;
      document.getElementById('hidePassedToggle').checked = state.hidePassed;
      document.getElementById('selectedOnlyToggle').checked = state.selectedOnly;
      document.getElementById('errorsOnlyToggle').checked = state.errorsOnly;
    }

    function readFilterControls() {
      return {
        search: document.getElementById('searchInput').value.trim().toLowerCase(),
        severity: document.getElementById('severityFilter').value,
        status: document.getElementById('statusFilter').value,
        category: document.getElementById('categoryFilter').value,
        pillar: document.getElementById('pillarFilter').value,
        hidePassed: document.getElementById('hidePassedToggle').checked,
        selectedOnly: document.getElementById('selectedOnlyToggle').checked,
        errorsOnly: document.getElementById('errorsOnlyToggle').checked
      };
    }

    function resetFilters() {
      const state = { search: '', severity: '', status: '', category: '', pillar: '', hidePassed: false, selectedOnly: false, errorsOnly: false };
      applyFilterControls(state);
      saveFilterState(state);
      applyFilters();
    }

    function elementMatchesFilters(element, state, selectedSet) {
      if (state.search && !(element.dataset.search || '').toLowerCase().includes(state.search)) { return false; }
      if (state.severity && element.dataset.severity !== state.severity) { return false; }
      if (state.status && element.dataset.status !== state.status) { return false; }
      if (state.category && element.dataset.category !== state.category) { return false; }
      if (state.pillar && element.dataset.pillar !== state.pillar) { return false; }
      if (state.hidePassed && element.dataset.status === 'passed') { return false; }
      if (state.selectedOnly && !selectedSet.has(element.dataset.findingId)) { return false; }
      if (state.errorsOnly && element.dataset.coveragegap !== 'true') { return false; }
      return true;
    }

    function applyFilters() {
      const state = readFilterControls();
      saveFilterState(state);
      const selectedSet = new Set(loadPlannerSelection());
      let visibleOverview = 0;
      let visibleDetails = 0;

      document.querySelectorAll('[data-overview-row]').forEach(row => {
        const isVisible = elementMatchesFilters(row, state, selectedSet);
        row.hidden = !isVisible;
        if (isVisible) { visibleOverview += 1; }
      });

      document.querySelectorAll('[data-detail-card]').forEach(card => {
        const isVisible = elementMatchesFilters(card, state, selectedSet);
        card.hidden = !isVisible;
        if (isVisible) { visibleDetails += 1; }
      });

      document.querySelectorAll('[data-section-group]').forEach(group => {
        let groupVisibleCount = 0;
        group.querySelectorAll('[data-section-item]').forEach(item => {
          const isVisible = elementMatchesFilters(item, state, selectedSet);
          item.hidden = !isVisible;
          if (isVisible) { groupVisibleCount += 1; }
        });

        const countNode = group.querySelector('[data-section-count]');
        if (countNode) { countNode.textContent = String(groupVisibleCount); }
        const emptyNode = group.querySelector('[data-section-empty]');
        if (emptyNode) { emptyNode.hidden = groupVisibleCount !== 0; }
      });

      document.getElementById('overviewEmptyState').hidden = visibleOverview !== 0;
      document.getElementById('detailsEmptyState').hidden = visibleDetails !== 0;
    }

    function onPlannerCheckboxChange(event) {
      const checkbox = event.target;
      const findingId = checkbox.dataset.findingId;
      if (!findingId) { return; }

      const selectedSet = new Set(loadPlannerSelection());
      if (checkbox.checked) {
        selectedSet.add(findingId);
      } else {
        selectedSet.delete(findingId);
      }

      const selectedIds = [...selectedSet];
      savePlannerSelection(selectedIds);
      syncPlannerCheckboxes(selectedIds);
      updatePlannerSummary();
      applyFilters();
    }

    function escapeCsvValue(value) {
      const text = value == null ? '' : String(value);
      if (text.includes('"') || text.includes(',') || text.includes('\n')) {
        return '"' + text.replace(/"/g, '""') + '"';
      }
      return text;
    }

    function downloadFile(content, fileName, contentType) {
      const blob = new Blob([content], { type: contentType });
      const blobUrl = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = blobUrl;
      link.download = fileName;
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      URL.revokeObjectURL(blobUrl);
    }

    function exportPlannerCsv() {
      const selectedItems = getSelectedPlannerItems();
      const headers = ['Id', 'Title', 'Severity', 'Status', 'Category', 'OwnerHint', 'Pillar', 'Source', 'RemediationKey', 'WhyItMatters'];
      const rows = selectedItems.map(item => headers.map(header => escapeCsvValue(item[header])).join(','));
      const csv = [headers.join(','), ...rows].join('\r\n');
      downloadFile(csv, plannerFileStem + '.csv', 'text/csv;charset=utf-8');
    }

    function exportPlannerJson() {
      const json = JSON.stringify(getSelectedPlannerItems(), null, 2);
      downloadFile(json, plannerFileStem + '.json', 'application/json;charset=utf-8');
    }

    function applyTheme(theme) {
      const nextTheme = theme === 'dark' ? 'dark' : 'light';
      document.documentElement.setAttribute('data-theme', nextTheme);
      safeSetItem(themeStorageKey, nextTheme);
      document.getElementById('themeToggle').textContent = nextTheme === 'dark' ? reportConfig.ThemeToggleLightLabel : reportConfig.ThemeToggleDarkLabel;
    }

    function toggleTheme() {
      const currentTheme = document.documentElement.getAttribute('data-theme') === 'dark' ? 'dark' : 'light';
      applyTheme(currentTheme === 'dark' ? 'light' : 'dark');
    }

    applyTheme(safeGetItem(themeStorageKey) === 'dark' ? 'dark' : 'light');
    applyFilterControls(loadFilterState());
    syncPlannerCheckboxes(loadPlannerSelection());
    updatePlannerSummary();
    applyFilters();

    document.querySelectorAll('.planner-checkbox').forEach(checkbox => checkbox.addEventListener('change', onPlannerCheckboxChange));
    ['searchInput', 'severityFilter', 'statusFilter', 'categoryFilter', 'pillarFilter', 'hidePassedToggle', 'selectedOnlyToggle', 'errorsOnlyToggle'].forEach(id => {
      document.getElementById(id).addEventListener(id === 'searchInput' ? 'input' : 'change', applyFilters);
    });
    document.getElementById('resetFiltersButton').addEventListener('click', resetFilters);
    document.getElementById('themeToggle').addEventListener('click', toggleTheme);
    document.getElementById('plannerExportCsv').addEventListener('click', exportPlannerCsv);
    document.getElementById('plannerExportJson').addEventListener('click', exportPlannerJson);
  </script>
</body>
</html>
"@

    $html = $htmlHead + $htmlBody + $htmlScript
    return (Write-ReportHtmlOutput -OutputPath $OutputPath -Html $html)
}

Export-ModuleMember -Function New-M365HTMLReport
