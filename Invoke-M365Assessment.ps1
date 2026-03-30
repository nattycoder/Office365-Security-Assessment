<#
.SYNOPSIS
Runs the Microsoft 365 security assessment with child-process workload isolation.

.DESCRIPTION
Modification log:
- 2026-03-26: Added deterministic preflight validation for PowerShell runtime, required workload modules, and known cross-module conflict risks.
- 2026-03-26: Refactored authentication and workload execution into isolated child Windows PowerShell 5.1 processes for Graph, Exchange Online, SharePoint Online, and Teams.
- 2026-03-26: Added finding normalization before scoring/export to prevent deserialization and type-mismatch crashes in Get-PostureScore.
- 2026-03-26: Standardized failure records and child-process crash handling so failed workloads degrade to coverage failures instead of terminating the orchestrator.

Runbook:
1. Parent process performs startup compatibility checks and external module preflight without importing workload modules.
2. Parent launches a Graph child to authenticate, resolve tenant metadata, resolve the SharePoint admin URL, and prepare the context template.
3. Parent launches a Graph child to resolve shared Graph evidence and Defender fallback evidence, then isolated Exchange Online, SharePoint Online, and Teams children for workload-specific collection.
4. Parent merges child JSON artifacts, normalizes findings, computes score, and publishes JSON/HTML/workbook outputs according to Strict or BestEffort mode.
#>
[CmdletBinding(DefaultParameterSetName = 'Run')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Run')][string]$TenantId,
    [Parameter(Mandatory, ParameterSetName = 'Run')][string]$ClientId,
    [Parameter(ParameterSetName = 'Run')][string]$SharePointAdminUrl = '',
    [Parameter(ParameterSetName = 'Run')][switch]$SkipEXO,
    [Parameter(ParameterSetName = 'Run')][switch]$SkipSPO,
    [Parameter(ParameterSetName = 'Run')][switch]$SkipTeams,
    [Parameter(ParameterSetName = 'Run')][switch]$SkipDefender,
    [Parameter(ParameterSetName = 'Run')][string]$OutputPath = $(if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) { Join-Path $PSScriptRoot 'Output' } else { Join-Path (Get-Location).Path 'Output' }),
    [Parameter(ParameterSetName = 'Run')][string]$ReportName = "M365-Assessment-$(Get-Date -Format 'yyyyMMdd-HHmmss').html",
    [Parameter(ParameterSetName = 'Run')][switch]$OpenReport,
    [Parameter(ParameterSetName = 'Run')][switch]$RetainRuntimeArtifacts,
    [Parameter(ParameterSetName = 'Run')][ValidateSet('Strict', 'BestEffort')][string]$ExecutionMode = 'Strict',
    [Parameter(Mandatory, ParameterSetName = 'Child')][switch]$ChildProcessMode,
    [Parameter(Mandatory, ParameterSetName = 'Child')][ValidateSet('Graph', 'ExchangeOnline', 'SharePointOnline', 'Teams')][string]$ChildWorkload,
    [Parameter(Mandatory, ParameterSetName = 'Child')][string]$ChildInputPath,
    [Parameter(Mandatory, ParameterSetName = 'Child')][string]$ChildOutputPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$script:AssessmentBuildVersion = '2026.03.26.1'

if ($PSCmdlet.ParameterSetName -eq 'Run') {
    $TenantId = [string]$TenantId
    $ClientId = [string]$ClientId
    $SharePointAdminUrl = [string]$SharePointAdminUrl
}

function Resolve-ProjectFilePath {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string[]]$Candidates,
        [switch]$Optional
    )

    foreach ($candidate in $Candidates) {
        $resolvedPath = Join-Path $PSScriptRoot $candidate
        if (Test-Path -Path $resolvedPath -PathType Leaf) {
            return $resolvedPath
        }
    }

    if ($Optional) {
        return $null
    }

    throw "Required file for [$Name] was not found under $PSScriptRoot."
}

function Get-RequiredRemediationKeys {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object[]]$Engines
    )

    $keys = @('ENGINE-ERROR')
    foreach ($engine in @($Engines)) {
        switch ([string]$engine.Source) {
            'EXO' {
                $keys += @('EXO-000')
                $keys += @(1..22 | ForEach-Object { 'EXO-{0:D3}' -f $_ })
            }
            'SPO' {
                $keys += @('SPO-000')
                $keys += @(1..15 | ForEach-Object { 'SPO-{0:D3}' -f $_ })
            }
            'Teams' {
                $keys += @('TEAMS-000')
                $keys += @(1..12 | ForEach-Object { 'TEAMS-{0:D3}' -f $_ })
            }
            'Defender' {
                $keys += @(1..10 | ForEach-Object { 'DEF-{0:D3}' -f $_ })
            }
        }
    }

    return @($keys | Sort-Object -Unique)
}

function Get-AssessmentDependencyCatalog {
    [CmdletBinding()]
    param()

    return @(
        [pscustomobject][ordered]@{
            Area        = 'Identity posture'
            Type        = 'OutOfScope'
            Description = 'Identity posture is assessed separately by a dedicated Entra ID security assessment solution. This workload-focused tool does not score or claim full identity assurance.'
        }
        [pscustomobject][ordered]@{
            Area        = 'Workload scope'
            Type        = 'InScope'
            Description = 'This assessment focuses on Exchange Online, SharePoint Online, Microsoft Teams, and Defender for Office 365.'
        }
        [pscustomobject][ordered]@{
            Area        = 'Cross-workload dependencies'
            Type        = 'Dependency'
            Description = 'Some workload findings reference identity, access-policy, or compliance dependencies, but they do not replace dedicated assessment of those domains.'
        }
        [pscustomobject][ordered]@{
            Area        = 'Consultant validation'
            Type        = 'Validation'
            Description = 'Manual-review, advisory, and informational findings remain visible for consultant follow-up and tenant-context validation.'
        }
    )
}

function Get-RelativeOutputLink {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$BasePath,
        [Parameter(Mandatory)][string]$TargetPath
    )

    if ([string]::IsNullOrWhiteSpace($TargetPath)) {
        return ''
    }

    try {
        $baseDirectory = Split-Path -Path $BasePath -Parent
        if ([string]::IsNullOrWhiteSpace($baseDirectory)) {
            $baseDirectory = (Get-Location).Path
        }

        $baseDirectory = [System.IO.Path]::GetFullPath($baseDirectory)
        $targetFullPath = [System.IO.Path]::GetFullPath($TargetPath)
        $baseUri = [System.Uri]::new(($baseDirectory.TrimEnd([char[]]@('\', '/')) + [System.IO.Path]::DirectorySeparatorChar))
        $targetUri = [System.Uri]::new($targetFullPath)
        return ([System.Uri]::UnescapeDataString($baseUri.MakeRelativeUri($targetUri).ToString()) -replace '\\', '/')
    }
    catch {
        return [System.IO.Path]::GetFileName($TargetPath)
    }
}

function Add-AssessmentRunWarning {
    [CmdletBinding()]
    param(
        [AllowNull()]
        [object]$Collection,
        [Parameter(Mandatory)][string]$Message
    )

    if ([string]::IsNullOrWhiteSpace($Message)) {
        return
    }

    if ($null -eq $Collection) {
        Write-Warning $Message
        return
    }

    if ($Collection -is [System.Collections.Generic.List[string]]) {
        if (-not $Collection.Contains($Message)) {
            [void]$Collection.Add($Message)
        }
        Write-Warning $Message
        return
    }

    if ($Collection -is [System.Collections.IList]) {
        if (-not ($Collection -contains $Message)) {
            [void]$Collection.Add($Message)
        }
        Write-Warning $Message
        return
    }

    Write-Warning $Message
}

function Add-AssessmentRunError {
    [CmdletBinding()]
    param(
        [AllowNull()]
        [object]$Collection,
        [Parameter(Mandatory)][string]$Message
    )

    if ([string]::IsNullOrWhiteSpace($Message)) {
        return
    }

    if ($null -eq $Collection) {
        Write-Warning $Message
        return
    }

    if ($Collection -is [System.Collections.Generic.List[string]]) {
        if (-not $Collection.Contains($Message)) {
            [void]$Collection.Add($Message)
        }
        Write-Warning $Message
        return
    }

    if ($Collection -is [System.Collections.IList]) {
        if (-not ($Collection -contains $Message)) {
            [void]$Collection.Add($Message)
        }
        Write-Warning $Message
        return
    }

    Write-Warning $Message
}

function New-AssessmentFailureRecord {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$FailureType,
        [string]$Stage = '',
        [string]$Workload = '',
        [string]$ModuleName = '',
        [string]$EngineName = '',
        [string]$Source = '',
        [string]$Message = '',
        [AllowNull()]$ErrorRecord = $null
    )

    $exceptionType = ''
    if ($null -ne $ErrorRecord -and $null -ne $ErrorRecord.Exception) {
        $exceptionType = [string]$ErrorRecord.Exception.GetType().FullName
        if ([string]::IsNullOrWhiteSpace($Message)) {
            $Message = [string]$ErrorRecord.Exception.Message
        }
    }

    $timestamp = [datetime]::UtcNow.ToString('o')

    [pscustomobject]@{
        FailureType   = $FailureType
        Stage         = $Stage
        Workload      = $Workload
        ModuleName    = $ModuleName
        EngineName    = $EngineName
        Source        = $Source
        Message       = $Message
        ExceptionType = $exceptionType
        Timestamp     = $timestamp
        TimestampUtc  = $timestamp
    }
}

function Get-ErrorRecordText {
    [CmdletBinding()]
    param(
        [AllowNull()]$ErrorRecord = $null
    )

    if ($null -eq $ErrorRecord) {
        return ''
    }

    try {
        return ([string](($ErrorRecord | Out-String).Trim()))
    }
    catch {
        if ($null -ne $ErrorRecord.Exception) {
            return [string]$ErrorRecord.Exception.Message
        }

        return [string]$ErrorRecord
    }
}

function New-ConnectionStatusRecord {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Workload,
        [Parameter(Mandatory)][string]$ModuleName,
        [Parameter(Mandatory)][string]$AuthMode,
        [bool]$Required = $false,
        [string]$Target = ''
    )

    [ordered]@{
        Workload             = $Workload
        ModuleName           = $ModuleName
        Required             = [bool]$Required
        Attempted            = $false
        Connected            = $false
        AuthMode             = $AuthMode
        Target               = $Target
        FailureMessage       = ''
        ExceptionType        = ''
        ReusedSession        = $false
        ResolutionSource     = ''
        IsGuessed            = $false
        CandidateTargets     = @()
        AttemptedAuthMethods = @()
        AttemptFailures      = @()
        TimestampUtc         = $null
        Scopes               = @()
        ModuleVersion        = ''
        SessionReset         = ''
        SessionResetMessage  = ''
    }
}

function Get-PublishedScoreSummary {
    [CmdletBinding()]
    param(
        [AllowNull()][object]$ScoreSummary = $null,
        [bool]$ScorePublishable = $true,
        [string[]]$AdditionalCoverageWarnings = @()
    )

    $coverageWarnings = @(
        @($AdditionalCoverageWarnings) +
        @(
            if ($null -ne $ScoreSummary) {
                @(Get-AssessmentStringArray -Items (Get-AssessmentObjectPropertyValue -Object $ScoreSummary -Name 'CoverageWarnings'))
            }
        )
    ) | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } | Sort-Object -Unique

    if ($null -eq $ScoreSummary) {
        return [pscustomobject]@{
            OverallScore             = $null
            Earned                   = 0
            Possible                 = 0
            ScorePublishable         = $false
            ScoreWithheldReasons     = @()
            ScoringMode              = ''
            RunStatus                = 'FailedCoverageGate'
            PillarScores             = @()
            CoverageFailures         = @()
            CoverageIncomplete       = [bool](@($coverageWarnings).Count -gt 0)
            CoverageWarnings         = @($coverageWarnings)
            FailedEngines            = @()
            ManualReviewHeavyPillars = @()
            CoverageState            = 'Failed'
            CoverageGapFindingIds    = @()
            CoverageBlockingFindingIds = @()
            CoverageBlockingFindingCount = 0
            ExecutionFailureEngines  = @()
            PartialEvidenceEngines   = @()
            ManualReviewLimitedEngines = @()
            ScoredFindingCount       = 0
            AdvisoryFindingCount     = 0
            ManualReviewFindingCount = 0
            CoverageFindingCount     = 0
            InformationalFindingCount = 0
        }
    }

    $overallScore = Get-AssessmentObjectPropertyValue -Object $ScoreSummary -Name 'OverallScore'
    $earned = Get-AssessmentObjectPropertyValue -Object $ScoreSummary -Name 'Earned'
    $possible = Get-AssessmentObjectPropertyValue -Object $ScoreSummary -Name 'Possible'
    $scoreSummaryPublishable = [bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $ScoreSummary -Name 'ScorePublishable') -Default $false)
    $scoreWithheldReasons = @(Get-AssessmentStringArray -Items (Get-AssessmentObjectPropertyValue -Object $ScoreSummary -Name 'ScoreWithheldReasons'))
    $scoringMode = [string](Get-AssessmentObjectPropertyValue -Object $ScoreSummary -Name 'ScoringMode')
    $runStatus = [string](Get-AssessmentObjectPropertyValue -Object $ScoreSummary -Name 'RunStatus')
    $pillarScores = @(ConvertTo-AssessmentObjectArray -InputObject (Get-AssessmentObjectPropertyValue -Object $ScoreSummary -Name 'PillarScores'))
    $coverageFailures = @(ConvertTo-AssessmentObjectArray -InputObject (Get-AssessmentObjectPropertyValue -Object $ScoreSummary -Name 'CoverageFailures'))
    $coverageIncomplete = [bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $ScoreSummary -Name 'CoverageIncomplete') -Default $false)
    $failedEngines = @(Get-AssessmentStringArray -Items (Get-AssessmentObjectPropertyValue -Object $ScoreSummary -Name 'FailedEngines'))
    $manualReviewHeavyPillars = @(Get-AssessmentStringArray -Items (Get-AssessmentObjectPropertyValue -Object $ScoreSummary -Name 'ManualReviewHeavyPillars'))
    $coverageState = [string](Get-AssessmentObjectPropertyValue -Object $ScoreSummary -Name 'CoverageState')
    $coverageGapFindingIds = @(Get-AssessmentStringArray -Items (Get-AssessmentObjectPropertyValue -Object $ScoreSummary -Name 'CoverageGapFindingIds'))
    $coverageBlockingFindingIds = @(Get-AssessmentStringArray -Items (Get-AssessmentObjectPropertyValue -Object $ScoreSummary -Name 'CoverageBlockingFindingIds'))
    $coverageBlockingFindingCount = [int](Get-AssessmentObjectPropertyValue -Object $ScoreSummary -Name 'CoverageBlockingFindingCount')
    $executionFailureEngines = @(Get-AssessmentStringArray -Items (Get-AssessmentObjectPropertyValue -Object $ScoreSummary -Name 'ExecutionFailureEngines'))
    $partialEvidenceEngines = @(Get-AssessmentStringArray -Items (Get-AssessmentObjectPropertyValue -Object $ScoreSummary -Name 'PartialEvidenceEngines'))
    $manualReviewLimitedEngines = @(Get-AssessmentStringArray -Items (Get-AssessmentObjectPropertyValue -Object $ScoreSummary -Name 'ManualReviewLimitedEngines'))
    $scoredFindingCount = [int](Get-AssessmentObjectPropertyValue -Object $ScoreSummary -Name 'ScoredFindingCount')
    $advisoryFindingCount = [int](Get-AssessmentObjectPropertyValue -Object $ScoreSummary -Name 'AdvisoryFindingCount')
    $manualReviewFindingCount = [int](Get-AssessmentObjectPropertyValue -Object $ScoreSummary -Name 'ManualReviewFindingCount')
    $coverageFindingCount = [int](Get-AssessmentObjectPropertyValue -Object $ScoreSummary -Name 'CoverageFindingCount')
    $informationalFindingCount = [int](Get-AssessmentObjectPropertyValue -Object $ScoreSummary -Name 'InformationalFindingCount')

    if ($ScorePublishable) {
        return [pscustomobject]@{
            OverallScore             = $overallScore
            Earned                   = $earned
            Possible                 = $possible
            ScorePublishable         = $scoreSummaryPublishable
            ScoreWithheldReasons     = @($scoreWithheldReasons)
            ScoringMode              = $scoringMode
            RunStatus                = $runStatus
            PillarScores             = @($pillarScores)
            CoverageFailures         = @($coverageFailures)
            CoverageIncomplete       = $coverageIncomplete
            CoverageWarnings         = @($coverageWarnings)
            FailedEngines            = @($failedEngines)
            ManualReviewHeavyPillars = @($manualReviewHeavyPillars)
            CoverageState            = $coverageState
            CoverageGapFindingIds    = @($coverageGapFindingIds)
            CoverageBlockingFindingIds = @($coverageBlockingFindingIds)
            CoverageBlockingFindingCount = [int]$coverageBlockingFindingCount
            ExecutionFailureEngines  = @($executionFailureEngines)
            PartialEvidenceEngines   = @($partialEvidenceEngines)
            ManualReviewLimitedEngines = @($manualReviewLimitedEngines)
            ScoredFindingCount       = $scoredFindingCount
            AdvisoryFindingCount     = $advisoryFindingCount
            ManualReviewFindingCount = $manualReviewFindingCount
            CoverageFindingCount     = $coverageFindingCount
            InformationalFindingCount = $informationalFindingCount
        }
    }

    return [pscustomobject]@{
        OverallScore             = $null
        Earned                   = $earned
        Possible                 = $possible
        ScorePublishable         = $false
        ScoreWithheldReasons     = @($scoreWithheldReasons)
        ScoringMode              = $scoringMode
        RunStatus                = $runStatus
        PillarScores             = @()
        CoverageFailures         = @($coverageFailures)
        CoverageIncomplete       = [bool]$true
        CoverageWarnings         = @($coverageWarnings)
        FailedEngines            = @($failedEngines)
        ManualReviewHeavyPillars = @($manualReviewHeavyPillars)
        CoverageState            = $coverageState
        CoverageGapFindingIds    = @($coverageGapFindingIds)
        CoverageBlockingFindingIds = @($coverageBlockingFindingIds)
        CoverageBlockingFindingCount = [int]$coverageBlockingFindingCount
        ExecutionFailureEngines  = @($executionFailureEngines)
        PartialEvidenceEngines   = @($partialEvidenceEngines)
        ManualReviewLimitedEngines = @($manualReviewLimitedEngines)
        ScoredFindingCount       = $scoredFindingCount
        AdvisoryFindingCount     = $advisoryFindingCount
        ManualReviewFindingCount = $manualReviewFindingCount
        CoverageFindingCount     = $coverageFindingCount
        InformationalFindingCount = $informationalFindingCount
    }
}

function Get-AssessmentRunReadinessProfile {
    [CmdletBinding()]
    param(
        [string]$RunStatus = 'Completed',
        [bool]$DeliverableReady = $false,
        [bool]$ScorePublishable = $false,
        [AllowEmptyCollection()][string[]]$ManualReviewLimitedEngines = @(),
        [AllowEmptyCollection()][string[]]$ManualReviewHeavyPillars = @(),
        [int]$ManualReviewFindingCount = 0,
        [int]$TotalFindingCount = 0
    )

    $normalizedManualReviewLimitedEngines = @(Get-AssessmentStringArray -Items $ManualReviewLimitedEngines)
    $normalizedManualReviewHeavyPillars = @(Get-AssessmentStringArray -Items $ManualReviewHeavyPillars)
    $readinessReasons = New-Object System.Collections.Generic.List[string]

    if (-not $ScorePublishable -or -not $DeliverableReady -or $RunStatus -in @('FailedExecution', 'FailedCoverageGate')) {
        if (-not $ScorePublishable) {
            $readinessReasons.Add('Score publication was withheld for this run.')
        }
        if (-not $DeliverableReady) {
            $readinessReasons.Add('Deliverable gates were not satisfied for this run.')
        }
        if ($RunStatus -in @('FailedExecution', 'FailedCoverageGate')) {
            $readinessReasons.Add(('Run status requires diagnostic handling: {0}.' -f $RunStatus))
        }

        return [pscustomobject][ordered]@{
            ReadinessState         = 'InternalDiagnostic'
            ConsultantDraftReady   = $false
            ClientDeliverableReady = $false
            ReadinessReasons       = @($readinessReasons | Sort-Object -Unique)
        }
    }

    $manualReviewRatio = 0.0
    if ($TotalFindingCount -gt 0) {
        $manualReviewRatio = ([double]$ManualReviewFindingCount / [double]$TotalFindingCount)
    }

    $consultantDraftRequired = [bool](
        @($normalizedManualReviewLimitedEngines).Count -ge 2 -or
        @($normalizedManualReviewHeavyPillars).Count -gt 0 -or
        ($ManualReviewFindingCount -ge 10) -or
        ($TotalFindingCount -gt 0 -and $ManualReviewFindingCount -ge 5 -and $manualReviewRatio -ge 0.35)
    )

    if ($consultantDraftRequired) {
        if (@($normalizedManualReviewLimitedEngines).Count -gt 0) {
            $readinessReasons.Add(('Manual-review-limited engines: {0}.' -f (@($normalizedManualReviewLimitedEngines) -join ', ')))
        }
        if (@($normalizedManualReviewHeavyPillars).Count -gt 0) {
            $readinessReasons.Add(('Manual-review-heavy pillars: {0}.' -f (@($normalizedManualReviewHeavyPillars) -join ', ')))
        }
        if ($ManualReviewFindingCount -gt 0) {
            $readinessReasons.Add(('Manual-review findings: {0} of {1} total findings.' -f $ManualReviewFindingCount, $TotalFindingCount))
        }

        return [pscustomobject][ordered]@{
            ReadinessState         = 'ConsultantDraft'
            ConsultantDraftReady   = $true
            ClientDeliverableReady = $false
            ReadinessReasons       = @($readinessReasons | Sort-Object -Unique)
        }
    }

    return [pscustomobject][ordered]@{
        ReadinessState         = 'ClientDeliverable'
        ConsultantDraftReady   = $true
        ClientDeliverableReady = $true
        ReadinessReasons       = @()
    }
}

function Write-AssessmentRawOutput {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$RawOutput,
        [Parameter(Mandatory)][string]$Path
    )

    $RawOutput | ConvertTo-Json -Depth 20 | Set-Content -Path $Path -Encoding UTF8
}

function New-AssessmentHtmlExportResult {
    [CmdletBinding()]
    param(
        [bool]$Generated = $false,
        [string]$OutputPath = '',
        [bool]$AllowHtmlDelivery = $true,
        [bool]$DeliverableReady = $false,
        [bool]$RenderSucceeded = $false,
        [bool]$RenderFailed = $false,
        [string]$FailureMessage = '',
        [bool]$WatermarkedAsDiagnostic = $false
    )

    [pscustomobject][ordered]@{
        Generated               = [bool]$Generated
        OutputPath              = if ([string]::IsNullOrWhiteSpace($OutputPath)) { '' } else { $OutputPath }
        AllowHtmlDelivery       = [bool]$AllowHtmlDelivery
        DeliverableReady        = [bool]$DeliverableReady
        RenderSucceeded         = [bool]$RenderSucceeded
        RenderFailed            = [bool]$RenderFailed
        FailureMessage          = if ([string]::IsNullOrWhiteSpace($FailureMessage)) { '' } else { $FailureMessage }
        WatermarkedAsDiagnostic = [bool]$WatermarkedAsDiagnostic
    }
}

function Get-AssessmentChildDiagnosticMessages {
    [CmdletBinding()]
    param(
        [AllowNull()]$ChildResult = $null
    )

    @(
        @(Get-AssessmentStringArray -Items (Get-AssessmentObjectPropertyValue -Object $ChildResult -Name 'RunWarnings')) +
        @(Get-AssessmentStringArray -Items (Get-AssessmentObjectPropertyValue -Object $ChildResult -Name 'RunErrors')) +
        @(
            foreach ($diagnostic in @(ConvertTo-AssessmentObjectArray -InputObject (Get-AssessmentObjectPropertyValue -Object $ChildResult -Name 'DependencyDiagnostics'))) {
                $message = [string](Get-AssessmentObjectPropertyValue -Object $diagnostic -Name 'Message')
                if ([string]::IsNullOrWhiteSpace($message)) {
                    $message = [string]$diagnostic
                }

                if (-not [string]::IsNullOrWhiteSpace($message)) {
                    $message
                }
            }
        )
    ) | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } | Sort-Object -Unique
}

function Get-AssessmentEngineCoverageState {
    [CmdletBinding()]
    param(
        [bool]$Attempted = $false,
        [AllowEmptyCollection()][object[]]$Findings = @(),
        [AllowEmptyCollection()][object[]]$Failures = @(),
        [AllowEmptyCollection()][string[]]$Warnings = @()
    )

    if (-not $Attempted) {
        return 'NotRun'
    }

    $normalizedFindings = @(
        ConvertTo-AssessmentObjectArray -InputObject $Findings |
            Where-Object { $null -ne $_ }
    )
    $normalizedFailures = @(
        ConvertTo-AssessmentObjectArray -InputObject $Failures |
            Where-Object { $null -ne $_ }
    )
    $normalizedWarnings = @(
        Get-AssessmentStringArray -Items $Warnings |
            Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) }
    )

    if (@(
            $normalizedFailures |
                Where-Object {
                    [string](Get-AssessmentObjectPropertyValue -Object $_ -Name 'FailureType') -in @('EngineFailure', 'ContractValidationFailure', 'ChildProcessFailure', 'ConnectionFailure')
                }
        ).Count -gt 0) {
        return 'Failed'
    }

    if (@(
            $normalizedFindings |
                Where-Object { Test-IsEngineErrorFinding -Finding $_ }
        ).Count -gt 0) {
        return 'Failed'
    }

    if (@(
            $normalizedFindings |
                Where-Object { Test-IsAssessmentCoverageGapFinding -Finding $_ }
        ).Count -gt 0) {
        return 'Partial'
    }

    if (@(
            $normalizedFindings |
                Where-Object { [string](Get-AssessmentObjectPropertyValue -Object $_ -Name 'ScoreEligibility') -eq 'ManualReview' }
        ).Count -gt 0) {
        return 'ManualReview'
    }

    if (@($normalizedFindings).Count -gt 0) {
        return 'Assessed'
    }

    return 'NoFindings'
}

function Test-AssessmentFailureRecordType {
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()][object[]]$Failures = @(),
        [AllowEmptyCollection()][string[]]$FailureTypes = @()
    )

    foreach ($failure in @(ConvertTo-AssessmentObjectArray -InputObject $Failures)) {
        $failureType = [string](Get-AssessmentObjectPropertyValue -Object $failure -Name 'FailureType')
        if ([string]::IsNullOrWhiteSpace($failureType)) {
            continue
        }

        if (@($FailureTypes).Count -gt 0 -and $FailureTypes -contains $failureType) {
            return $true
        }
    }

    return $false
}

function New-AssessmentEngineResultRecord {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$EngineName,
        [Parameter(Mandatory)][string]$Workload,
        [Parameter(Mandatory)][string]$Source,
        [bool]$Attempted = $false,
        [bool]$DependencyReady = $false,
        [bool]$Connected = $false,
        [AllowNull()]$ChildResult = $null,
        [AllowEmptyCollection()][object[]]$Findings = @(),
        [AllowEmptyCollection()][object[]]$Failures = @(),
        [AllowEmptyCollection()][string[]]$Warnings = @(),
        [string]$OutputArtifactPath = ''
    )

    $normalizedFindings = @(
        ConvertTo-AssessmentObjectArray -InputObject $Findings |
            Where-Object { $null -ne $_ }
    )
    $normalizedFailures = @(
        ConvertTo-AssessmentObjectArray -InputObject $Failures |
            Where-Object { $null -ne $_ }
    )
    $normalizedWarnings = @(
        Get-AssessmentStringArray -Items $Warnings |
            Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) }
    )
    $coverageState = Get-AssessmentEngineCoverageState -Attempted:$Attempted -Findings @($normalizedFindings) -Failures @($normalizedFailures) -Warnings @($normalizedWarnings)
    $coverageGapFindings = @(
        $normalizedFindings |
            Where-Object { Test-IsAssessmentCoverageGapFinding -Finding $_ }
    )
    $coverageBlockingFindings = @(
        $coverageGapFindings |
            Where-Object { Test-IsCoverageBlockingFinding -Finding $_ }
    )
    $manualReviewFindings = @(
        $normalizedFindings |
            Where-Object { [string](Get-AssessmentObjectPropertyValue -Object $_ -Name 'ScoreEligibility') -eq 'ManualReview' }
    )
    $advisoryFindings = @(
        $normalizedFindings |
            Where-Object { [string](Get-AssessmentObjectPropertyValue -Object $_ -Name 'ScoreEligibility') -eq 'Advisory' }
    )
    $dependencyDegradationReasons = @(
        if (-not $DependencyReady) {
            'Required dependency readiness checks did not succeed for this engine.'
        }
        foreach ($failure in @($normalizedFailures)) {
            $failureType = [string](Get-AssessmentObjectPropertyValue -Object $failure -Name 'FailureType')
            if ($failureType -in @('ConnectionFailure', 'ChildProcessFailure')) {
                [string](Get-AssessmentObjectPropertyValue -Object $failure -Name 'Message')
            }
        }
        foreach ($warning in @($normalizedWarnings)) {
            if ([string]$warning -match '(?i)fallback|unavailable|not connected|optional scopes|supplemental evidence') {
                [string]$warning
            }
        }
    ) | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } | Sort-Object -Unique

    $childRuntime = Get-AssessmentObjectPropertyValue -Object $ChildResult -Name 'Runtime'
    $childTimings = Get-AssessmentObjectPropertyValue -Object $ChildResult -Name 'Timings'
    $childRuntimeUsed = [pscustomobject][ordered]@{
        EngineName        = [string](Get-AssessmentObjectPropertyValue -Object $childRuntime -Name 'EngineName')
        PowerShellVersion = [string](Get-AssessmentObjectPropertyValue -Object $childRuntime -Name 'PowerShellVersion')
        TimestampUtc      = [string](Get-AssessmentObjectPropertyValue -Object $childRuntime -Name 'TimestampUtc')
    }

    $reportedChildSucceeded = [bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $ChildResult -Name 'ChildSucceeded') -Default $false)
    $hasContractValidationFailure = Test-AssessmentFailureRecordType -Failures @($normalizedFailures) -FailureTypes @('ContractValidationFailure')
    $hasExecutionFailure = Test-AssessmentFailureRecordType -Failures @($normalizedFailures) -FailureTypes @('EngineFailure', 'ChildProcessFailure')
    $hasDependencyFailure = Test-AssessmentFailureRecordType -Failures @($normalizedFailures) -FailureTypes @('ConnectionFailure')
    $hasValidNormalizedFindings = (@($normalizedFindings).Count -gt 0)
    $hasCoverageGaps = (@($coverageGapFindings).Count -gt 0)
    $manualReviewLimited = [bool](
        @($manualReviewFindings).Count -gt 0 -and
        @($coverageGapFindings).Count -eq 0 -and
        @($coverageBlockingFindings).Count -eq 0 -and
        @($normalizedFailures).Count -eq 0
    )
    $childProcessState = if (-not $Attempted) {
        'NotAttempted'
    }
    elseif ($hasContractValidationFailure) {
        'FailedContractValidation'
    }
    elseif ((-not $DependencyReady) -or ($hasDependencyFailure -and -not $hasValidNormalizedFindings) -or ((-not $Connected) -and -not $hasValidNormalizedFindings)) {
        'DependencyUnavailable'
    }
    elseif ($hasExecutionFailure -or ((-not $reportedChildSucceeded) -and -not $hasValidNormalizedFindings)) {
        'FailedExecution'
    }
    elseif (-not $hasValidNormalizedFindings) {
        'FailedExecution'
    }
    elseif ($hasCoverageGaps -or $coverageState -eq 'Partial') {
        'CompletedWithCoverageGaps'
    }
    else {
        'Completed'
    }
    $executionFailed = [bool]($childProcessState -in @('FailedExecution', 'FailedContractValidation', 'DependencyUnavailable'))

    [pscustomobject][ordered]@{
        EngineName            = $EngineName
        Workload              = $Workload
        Source                = $Source
        Attempted             = [bool]$Attempted
        DependencyReady       = [bool]$DependencyReady
        Connected             = [bool]$Connected
        ChildProcessState     = $childProcessState
        ChildProcessSucceeded = [bool]($childProcessState -in @('Completed', 'CompletedWithCoverageGaps'))
        FindingCountReturned  = @($normalizedFindings).Count
        CoverageState         = $coverageState
        ExecutionFailed       = [bool]$executionFailed
        CoverageBlocking      = [bool](@($coverageBlockingFindings).Count -gt 0)
        CoverageBlockingFindingCount = [int]@($coverageBlockingFindings).Count
        CoverageGapFindingCount = [int]@($coverageGapFindings).Count
        ManualReviewLimited   = [bool]$manualReviewLimited
        ManualReviewFindingCount = [int]@($manualReviewFindings).Count
        AdvisoryFindingCount  = [int]@($advisoryFindings).Count
        CoverageBlockingFindingIds = @(
            $coverageBlockingFindings |
                ForEach-Object { [string](Get-AssessmentObjectPropertyValue -Object $_ -Name 'Id') } |
                Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } |
                Sort-Object -Unique
        )
        StartedAtUtc          = [string](Get-AssessmentObjectPropertyValue -Object $childTimings -Name 'StartedAtUtc')
        CompletedAtUtc        = [string](Get-AssessmentObjectPropertyValue -Object $childTimings -Name 'CompletedAtUtc')
        DurationMs            = [int](Get-AssessmentObjectPropertyValue -Object $childTimings -Name 'DurationMs')
        DependencyDegradationReasons = @($dependencyDegradationReasons)
        Warnings              = @($normalizedWarnings)
        Failures              = @($normalizedFailures)
        ChildRuntimeUsed      = $childRuntimeUsed
        OutputArtifactPath    = if ([string]::IsNullOrWhiteSpace($OutputArtifactPath)) { '' } else { $OutputArtifactPath }
    }
}

function Get-AssessmentRelevantFailures {
    [CmdletBinding()]
    param(
        [AllowNull()]$ChildResolution = $null,
        [AllowNull()]$ChildResult = $null,
        [AllowEmptyCollection()][string[]]$RelevantSources = @(),
        [AllowEmptyCollection()][string[]]$RelevantEngines = @(),
        [AllowEmptyCollection()][string[]]$RelevantWorkloads = @()
    )

    $allFailures = @(
        if ($null -ne $ChildResolution -and -not [bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $ChildResolution -Name 'Valid') -Default $false)) {
            Get-AssessmentObjectPropertyValue -Object $ChildResolution -Name 'Failure'
        }
        ConvertTo-AssessmentObjectArray -InputObject (Get-AssessmentObjectPropertyValue -Object $ChildResult -Name 'RunFailures')
        ConvertTo-AssessmentObjectArray -InputObject (Get-AssessmentObjectPropertyValue -Object $ChildResult -Name 'CoverageFailures')
    )

    $filtered = @(
        foreach ($failure in @(ConvertTo-AssessmentObjectArray -InputObject $allFailures)) {
            if ($null -eq $failure) {
                continue
            }

            $failureSource = [string](Get-AssessmentObjectPropertyValue -Object $failure -Name 'Source')
            $failureEngine = [string](Get-AssessmentObjectPropertyValue -Object $failure -Name 'EngineName')
            $failureWorkload = [string](Get-AssessmentObjectPropertyValue -Object $failure -Name 'Workload')
            if ((@($RelevantSources).Count -gt 0 -and $RelevantSources -contains $failureSource) -or
                (@($RelevantEngines).Count -gt 0 -and $RelevantEngines -contains $failureEngine) -or
                (@($RelevantWorkloads).Count -gt 0 -and $RelevantWorkloads -contains $failureWorkload)) {
                $failure
            }
        }
    )

    if (@($filtered).Count -gt 0) {
        return @($filtered)
    }

    return @(
        if ($null -ne $ChildResolution -and -not [bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $ChildResolution -Name 'Valid') -Default $false)) {
            Get-AssessmentObjectPropertyValue -Object $ChildResolution -Name 'Failure'
        }
    )
}

function New-AssessmentManifestState {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$GeneratedAtUtc,
        [Parameter(Mandatory)][string]$ExecutionMode,
        [Parameter(Mandatory)][string]$RunStatus,
        [Parameter(Mandatory)][bool]$DeliverableReady,
        [Parameter(Mandatory)][bool]$ScorePublishable,
        [AllowEmptyCollection()][object[]]$Findings = @(),
        [AllowEmptyCollection()][object[]]$EngineResults = @(),
        [AllowNull()]$WorkbookExportResult = $null,
        [AllowNull()]$HtmlExportResult = $null,
        [AllowNull()]$PublishedScoreResult = $null,
        [AllowEmptyCollection()][object[]]$RunWarnings = @(),
        [AllowEmptyCollection()][object[]]$RunErrors = @(),
        [AllowEmptyCollection()][object[]]$RunFailures = @(),
        [AllowEmptyCollection()][object[]]$CoverageFailures = @(),
        [AllowEmptyCollection()][object[]]$FailedEngines = @(),
        [AllowEmptyCollection()][object[]]$ExecutionFailureEngines = @(),
        [AllowEmptyCollection()][object[]]$PartialEvidenceEngines = @(),
        [AllowEmptyCollection()][object[]]$ManualReviewLimitedEngines = @(),
        [AllowEmptyCollection()][object[]]$AssessmentDependencies = @(),
        [bool]$RemediationContentLoaded = $false,
        [string]$RuntimeScratchPath = '',
        [bool]$ChildProcessArtifactsRetained = $false,
        [AllowNull()]$ConnectionResults = $null
    )

    $findingSummary = New-AssessmentFindingSummary -Findings @($Findings)
    return (New-AssessmentRunManifest `
            -SchemaVersion 1 `
            -AssessmentBuildVersion $script:AssessmentBuildVersion `
            -GeneratedAtUtc $GeneratedAtUtc `
            -ExecutionMode $ExecutionMode `
            -RunStatus $RunStatus `
            -DeliverableReady:$DeliverableReady `
            -ScorePublishable:$ScorePublishable `
            -ReadinessState ([string](Get-AssessmentObjectPropertyValue -Object $PublishedScoreResult -Name 'ReadinessState')) `
            -ConsultantDraftReady ([bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $PublishedScoreResult -Name 'ConsultantDraftReady') -Default $false)) `
            -ClientDeliverableReady ([bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $PublishedScoreResult -Name 'ClientDeliverableReady') -Default $false)) `
            -CoverageState ([string](Get-AssessmentObjectPropertyValue -Object $PublishedScoreResult -Name 'CoverageState')) `
            -CoverageIncomplete ([bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $PublishedScoreResult -Name 'CoverageIncomplete') -Default $false)) `
            -ScoreWithheldReasons @(Get-AssessmentStringArray -Items (Get-AssessmentObjectPropertyValue -Object $PublishedScoreResult -Name 'ScoreWithheldReasons')) `
            -ReadinessReasons @(Get-AssessmentStringArray -Items (Get-AssessmentObjectPropertyValue -Object $PublishedScoreResult -Name 'ReadinessReasons')) `
            -RunWarnings @(Get-AssessmentStringArray -Items $RunWarnings) `
            -RunErrors @(Get-AssessmentStringArray -Items $RunErrors) `
            -RunFailures @(ConvertTo-AssessmentObjectArray -InputObject $RunFailures) `
            -CoverageFailures @(ConvertTo-AssessmentObjectArray -InputObject $CoverageFailures) `
            -FailedEngines @(Get-AssessmentStringArray -Items $FailedEngines) `
            -ExecutionFailureEngines @(Get-AssessmentStringArray -Items $ExecutionFailureEngines) `
            -PartialEvidenceEngines @(Get-AssessmentStringArray -Items $PartialEvidenceEngines) `
            -ManualReviewLimitedEngines @(Get-AssessmentStringArray -Items $ManualReviewLimitedEngines) `
            -CoverageBlockingFindingIds @(Get-AssessmentStringArray -Items (Get-AssessmentObjectPropertyValue -Object $PublishedScoreResult -Name 'CoverageBlockingFindingIds')) `
            -CoverageBlockingFindingCount ([int](Get-AssessmentObjectPropertyValue -Object $PublishedScoreResult -Name 'CoverageBlockingFindingCount')) `
            -EngineResults @(ConvertTo-AssessmentObjectArray -InputObject $EngineResults) `
            -AssessmentDependencies @(ConvertTo-AssessmentObjectArray -InputObject $AssessmentDependencies) `
            -WorkbookExportResult $WorkbookExportResult `
            -HtmlExportResult $HtmlExportResult `
            -Findings @($Findings) `
            -FindingSummary $findingSummary `
            -ManualReviewHeavyPillars @(Get-AssessmentStringArray -Items (Get-AssessmentObjectPropertyValue -Object $PublishedScoreResult -Name 'ManualReviewHeavyPillars')) `
            -RemediationContentLoaded:$RemediationContentLoaded `
            -ParentHost (Get-AssessmentRuntimeLabel) `
            -ParentPowerShellEdition (Get-AssessmentPowerShellEdition) `
            -ParentPowerShellVersion (Get-AssessmentPowerShellVersion) `
            -ChildRuntimeModel 'Windows PowerShell 5.1 child-process isolation' `
            -RuntimeScratchPath $RuntimeScratchPath `
            -ChildProcessArtifactsRetained:$ChildProcessArtifactsRetained `
            -ConnectionResults $(if ($null -eq $ConnectionResults) { [pscustomobject]@{} } else { [pscustomobject]$ConnectionResults }))
}

function New-AssessmentReportScoreState {
    [CmdletBinding()]
    param(
        [AllowNull()]$PublishedScoreResult = $null,
        [AllowNull()]$FindingSummary = $null
    )

    [pscustomobject][ordered]@{
        OverallScore              = Get-AssessmentObjectPropertyValue -Object $PublishedScoreResult -Name 'OverallScore'
        Earned                    = [int](Get-AssessmentObjectPropertyValue -Object $PublishedScoreResult -Name 'Earned')
        Possible                  = [int](Get-AssessmentObjectPropertyValue -Object $PublishedScoreResult -Name 'Possible')
        ScorePublishable          = [bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $PublishedScoreResult -Name 'ScorePublishable') -Default $false)
        ScoreWithheldReasons      = @(Get-AssessmentStringArray -Items (Get-AssessmentObjectPropertyValue -Object $PublishedScoreResult -Name 'ScoreWithheldReasons'))
        ReadinessState            = [string](Get-AssessmentObjectPropertyValue -Object $PublishedScoreResult -Name 'ReadinessState')
        ConsultantDraftReady      = [bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $PublishedScoreResult -Name 'ConsultantDraftReady') -Default $false)
        ClientDeliverableReady    = [bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $PublishedScoreResult -Name 'ClientDeliverableReady') -Default $false)
        ReadinessReasons          = @(Get-AssessmentStringArray -Items (Get-AssessmentObjectPropertyValue -Object $PublishedScoreResult -Name 'ReadinessReasons'))
        ScoringMode               = [string](Get-AssessmentObjectPropertyValue -Object $PublishedScoreResult -Name 'ScoringMode')
        RunStatus                 = [string](Get-AssessmentObjectPropertyValue -Object $PublishedScoreResult -Name 'RunStatus')
        PillarScores              = @(ConvertTo-AssessmentObjectArray -InputObject (Get-AssessmentObjectPropertyValue -Object $PublishedScoreResult -Name 'PillarScores'))
        CoverageFailures          = @(ConvertTo-AssessmentObjectArray -InputObject (Get-AssessmentObjectPropertyValue -Object $PublishedScoreResult -Name 'CoverageFailures'))
        CoverageIncomplete        = [bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $PublishedScoreResult -Name 'CoverageIncomplete') -Default $false)
        CoverageWarnings          = @(Get-AssessmentStringArray -Items (Get-AssessmentObjectPropertyValue -Object $PublishedScoreResult -Name 'CoverageWarnings'))
        FailedEngines             = @(Get-AssessmentStringArray -Items (Get-AssessmentObjectPropertyValue -Object $PublishedScoreResult -Name 'FailedEngines'))
        ManualReviewHeavyPillars  = @(Get-AssessmentStringArray -Items (Get-AssessmentObjectPropertyValue -Object $PublishedScoreResult -Name 'ManualReviewHeavyPillars'))
        CoverageState             = [string](Get-AssessmentObjectPropertyValue -Object $PublishedScoreResult -Name 'CoverageState')
        CoverageGapFindingIds     = @(Get-AssessmentStringArray -Items (Get-AssessmentObjectPropertyValue -Object $PublishedScoreResult -Name 'CoverageGapFindingIds'))
        CoverageBlockingFindingIds = @(Get-AssessmentStringArray -Items (Get-AssessmentObjectPropertyValue -Object $PublishedScoreResult -Name 'CoverageBlockingFindingIds'))
        CoverageBlockingFindingCount = [int](Get-AssessmentObjectPropertyValue -Object $PublishedScoreResult -Name 'CoverageBlockingFindingCount')
        ExecutionFailureEngines   = @(Get-AssessmentStringArray -Items (Get-AssessmentObjectPropertyValue -Object $PublishedScoreResult -Name 'ExecutionFailureEngines'))
        PartialEvidenceEngines    = @(Get-AssessmentStringArray -Items (Get-AssessmentObjectPropertyValue -Object $PublishedScoreResult -Name 'PartialEvidenceEngines'))
        ManualReviewLimitedEngines = @(Get-AssessmentStringArray -Items (Get-AssessmentObjectPropertyValue -Object $PublishedScoreResult -Name 'ManualReviewLimitedEngines'))
        ScoredFindingCount        = [int](Get-AssessmentObjectPropertyValue -Object $PublishedScoreResult -Name 'ScoredFindingCount')
        AdvisoryFindingCount      = [int](Get-AssessmentObjectPropertyValue -Object $PublishedScoreResult -Name 'AdvisoryFindingCount')
        ManualReviewFindingCount  = [int](Get-AssessmentObjectPropertyValue -Object $PublishedScoreResult -Name 'ManualReviewFindingCount')
        CoverageFindingCount      = [int](Get-AssessmentObjectPropertyValue -Object $PublishedScoreResult -Name 'CoverageFindingCount')
        InformationalFindingCount = [int](Get-AssessmentObjectPropertyValue -Object $PublishedScoreResult -Name 'InformationalFindingCount')
        FindingSummary            = if ($null -eq $FindingSummary) { New-AssessmentFindingSummary } else { $FindingSummary }
    }
}


function Get-SharePointAdminUrl {
    [CmdletBinding()]
    param(
        [string]$TenantPrimaryDomain = '',
        [string]$TenantDisplayName = '',
        [string]$TenantInitialDomain = ''
    )

    $candidateDetails = @()
    $seenPrefixes = @{}

    function Add-SpoAdminCandidate {
        param(
            [Parameter(Mandatory)][string]$Prefix,
            [Parameter(Mandatory)][string]$ResolutionSource,
            [Parameter(Mandatory)][bool]$IsGuessed,
            [int]$Priority = 100
        )

        $normalizedPrefix = ([string]$Prefix).Trim().ToLowerInvariant()
        if ([string]::IsNullOrWhiteSpace($normalizedPrefix)) { return }
        if ($seenPrefixes.ContainsKey($normalizedPrefix)) { return }

        $seenPrefixes[$normalizedPrefix] = $true
        $candidateDetails += [pscustomobject]@{
            Prefix           = $normalizedPrefix
            Url              = "https://$normalizedPrefix-admin.sharepoint.com"
            ResolutionSource = $ResolutionSource
            IsGuessed        = $IsGuessed
            Priority         = [int]$Priority
        }

        Write-Verbose ("Added SPO candidate from {0}: {1}" -f $ResolutionSource, $normalizedPrefix)
    }

    try {
        Write-Verbose 'Resolving SharePoint admin URL from Graph verified domains.'
        $tenantResponse = Invoke-MgGraphRequest `
            -Method GET `
            -Uri "v1.0/organization?`$select=verifiedDomains" `
            -OutputType PSObject `
            -ErrorAction Stop

        $tenantInfo = $tenantResponse.value | Select-Object -First 1
        $verifiedDomains = @($tenantInfo.verifiedDomains)
        Write-Verbose ("Verified domains returned: {0}" -f $verifiedDomains.Count)

        foreach ($domain in $verifiedDomains) {
            $domainName = [string]$domain.name
            if ([string]::IsNullOrWhiteSpace($domainName)) { continue }
            if ($domainName -notlike '*.onmicrosoft.com') { continue }

            $prefix = ($domainName -replace '\.onmicrosoft\.com$', '').Trim().ToLowerInvariant()
            if ([string]::IsNullOrWhiteSpace($prefix)) { continue }

            $priority = 30
            $source = 'GraphVerifiedDomains'

            if ($domain.PSObject.Properties.Name -contains 'isInitial' -and [bool]$domain.isInitial) {
                $priority = 0
                $source = 'GraphInitialOnMicrosoftDomain'
            }
            elseif ($domain.PSObject.Properties.Name -contains 'isDefault' -and [bool]$domain.isDefault) {
                $priority = 10
                $source = 'GraphDefaultOnMicrosoftDomain'
            }

            Add-SpoAdminCandidate -Prefix $prefix -ResolutionSource $source -IsGuessed:$false -Priority $priority
        }
    }
    catch {
        Write-Verbose ("SharePoint admin URL resolution via Graph failed: {0}" -f $_.Exception.Message)
    }

    if (-not [string]::IsNullOrWhiteSpace($TenantInitialDomain) -and $TenantInitialDomain -like '*.onmicrosoft.com') {
        $prefix = ($TenantInitialDomain -replace '\.onmicrosoft\.com$', '').Trim().ToLowerInvariant()
        Add-SpoAdminCandidate -Prefix $prefix -ResolutionSource 'TenantInitialDomain' -IsGuessed:$false -Priority 5
    }

    if (-not [string]::IsNullOrWhiteSpace($TenantPrimaryDomain)) {
        $primaryDomainValue = [string]$TenantPrimaryDomain
        $prefix = if ($primaryDomainValue -like '*.onmicrosoft.com') {
            ($primaryDomainValue -replace '\.onmicrosoft\.com$', '').Trim().ToLowerInvariant()
        }
        else {
            ($primaryDomainValue -split '\.')[0].Trim().ToLowerInvariant()
        }

        $isGuessed = -not ($primaryDomainValue -like '*.onmicrosoft.com')
        $priority = if ($isGuessed) { 60 } else { 15 }
        Add-SpoAdminCandidate -Prefix $prefix -ResolutionSource 'TenantPrimaryDomain' -IsGuessed:$isGuessed -Priority $priority
    }

    if (-not [string]::IsNullOrWhiteSpace($TenantDisplayName)) {
        $prefix = (([string]$TenantDisplayName).ToLowerInvariant() -replace '\s', '').Trim()
        Add-SpoAdminCandidate -Prefix $prefix -ResolutionSource 'TenantDisplayName' -IsGuessed:$true -Priority 90
    }

    $candidateDetails = @($candidateDetails | Sort-Object Priority, Prefix)
    Write-Verbose ("SharePoint admin URL candidates: {0}" -f ((@($candidateDetails.Url) -join ', ')))

    $resolvedCandidate = if ($candidateDetails.Count -gt 0) { $candidateDetails[0] } else { $null }

    [pscustomobject]@{
        ResolvedUrl      = if ($resolvedCandidate) { [string]$resolvedCandidate.Url } else { '' }
        CandidateUrls    = @($candidateDetails | ForEach-Object { [string]$_.Url })
        ResolutionSource = if ($resolvedCandidate) { [string]$resolvedCandidate.ResolutionSource } else { 'Unresolved' }
        IsGuessed        = if ($resolvedCandidate) { [bool]$resolvedCandidate.IsGuessed } else { $true }
    }
}

function Invoke-CompatibleAssessmentCommand {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][hashtable]$Parameters
    )

    $command = Get-Command -Name $Name -ErrorAction Stop
    $compatibleParameters = @{}

    foreach ($entry in $Parameters.GetEnumerator()) {
        if ($command.Parameters.ContainsKey([string]$entry.Key)) {
            $compatibleParameters[[string]$entry.Key] = $entry.Value
        }
    }

    return (& $command @compatibleParameters)
}

function Reset-AssessmentAuthModules {
    [CmdletBinding()]
    param(
        [switch]$Graph,
        [switch]$Teams,
        [switch]$SharePoint,
        [switch]$ExchangeOnline
    )

    # Deprecated in favor of process isolation. Kept only for compatibility with
    # legacy code paths that may still call the helper.
    return
}

function Import-AssessmentModuleFresh {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ModuleName,
        [switch]$Graph,
        [switch]$Teams,
        [switch]$SharePoint,
        [switch]$ExchangeOnline
    )

    Import-Module $ModuleName -Force -ErrorAction Stop
}

function Test-AssessmentFileSyntax {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path
    )

    $tokens = $null
    $parseErrors = $null
    [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$parseErrors) | Out-Null
    return @($parseErrors)
}



function Invoke-AssessmentStage {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$StageName,
        [Parameter(Mandatory)][scriptblock]$ScriptBlock
    )

    Write-Verbose ("Entering stage: {0}" -f $StageName)
    try {
        $result = & $ScriptBlock
        Write-Verbose ("Completed stage: {0}" -f $StageName)
        return $result
    }
    catch {
        $detail = Get-ErrorRecordText -ErrorRecord $_
        throw ("Failed during {0}: {1}" -f $StageName, $detail)
    }
}

function Invoke-AssessmentStartupCompatibilityCheck {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][System.Collections.IDictionary]$ProjectFiles,
        [Parameter(Mandatory)][string]$CoreModulePath,
        [Parameter(Mandatory)][string]$ContextModulePath,
        [Parameter(Mandatory)][string]$CollectorModulePath,
        [Parameter(Mandatory)][string]$ReportModulePath,
        [Parameter(Mandatory)][object[]]$Engines
    )

    $issues = New-Object System.Collections.ArrayList

    foreach ($entry in @($ProjectFiles.GetEnumerator() | Sort-Object Key)) {
        $fileName = [string]$entry.Key
        $filePath = [string]$entry.Value

        if ([string]::IsNullOrWhiteSpace($filePath)) {
            [void]$issues.Add(("Required project file entry [{0}] did not resolve to a usable path." -f $fileName))
            continue
        }

        if (-not (Test-Path -Path $filePath -PathType Leaf)) {
            [void]$issues.Add(("Required project file [{0}] is missing at '{1}'." -f $fileName, $filePath))
            continue
        }

        foreach ($parseError in @(Test-AssessmentFileSyntax -Path $filePath)) {
            [void]$issues.Add(("File [{0}] has a PowerShell parse error at line {1}: {2}" -f $fileName, $parseError.Extent.StartLineNumber, $parseError.Message))
        }
    }

    $modulesToImport = @(
        @{ Name = 'Internal-Functions'; Path = $CoreModulePath; Required = $true },
        @{ Name = 'Assessment-Context'; Path = $ContextModulePath; Required = $true },
        @{ Name = 'M365-Inventory-Collector'; Path = $CollectorModulePath; Required = $true }
    )

    if (-not [string]::IsNullOrWhiteSpace($ReportModulePath)) {
        $modulesToImport += @{ Name = 'New-M365HTMLReport'; Path = $ReportModulePath; Required = $false }
    }

    foreach ($moduleToImport in $modulesToImport) {
        if ([string]::IsNullOrWhiteSpace([string]$moduleToImport.Path)) {
            if ([bool]$moduleToImport.Required) {
                [void]$issues.Add(("Required module [{0}] did not resolve to a usable path." -f [string]$moduleToImport.Name))
            }
            continue
        }

        try {
            Import-Module $moduleToImport.Path -Force -DisableNameChecking -ErrorAction Stop | Out-Null
        }
        catch {
            [void]$issues.Add(("Failed to import module [{0}] from '{1}': {2}" -f [string]$moduleToImport.Name, [string]$moduleToImport.Path, $_.Exception.Message))
        }
    }

    foreach ($requiredCommand in @('New-AssessmentContext', 'Get-PostureScore', 'Export-AssessmentToWorkbook')) {
        if (-not (Get-Command -Name $requiredCommand -ErrorAction SilentlyContinue)) {
            [void]$issues.Add(("Required command [{0}] was not available after local module import. This usually means the project files are mixed or incomplete." -f $requiredCommand))
        }
    }

    foreach ($engine in @($Engines | Where-Object { $_.Enabled })) {
        $engineName = [string]$engine.Name
        $enginePath = [string]$engine.Path

        if ([string]::IsNullOrWhiteSpace($enginePath)) {
            [void]$issues.Add(("Enabled engine [{0}] did not resolve to a script path." -f $engineName))
            continue
        }

        if (-not (Test-Path -Path $enginePath -PathType Leaf)) {
            [void]$issues.Add(("Enabled engine script [{0}] is missing at '{1}'." -f $engineName, $enginePath))
            continue
        }

        foreach ($parseError in @(Test-AssessmentFileSyntax -Path $enginePath)) {
            [void]$issues.Add(("Engine script [{0}] has a PowerShell parse error at line {1}: {2}" -f $engineName, $parseError.Extent.StartLineNumber, $parseError.Message))
        }
    }

    if ($issues.Count -gt 0) {
        throw ("Assessment startup compatibility validation failed. This looks like a mixed or incomplete local file set for build [{0}]. Resolve the issues below before rerunning:`n - {1}" -f $script:AssessmentBuildVersion, ($issues -join "`n - "))
    }
}

function Get-AssessmentTimestampUtc {
    [CmdletBinding()]
    param()

    return [datetime]::UtcNow.ToString('o')
}

function Get-AssessmentRuntimeLabel {
    [CmdletBinding()]
    param()

    $engineVersion = Get-AssessmentPowerShellVersion
    $engineEdition = Get-AssessmentPowerShellEdition
    $runtimeProductName = if ($engineEdition -eq 'Desktop') { 'Windows PowerShell' } else { 'PowerShell' }
    return ("{0} {1} ({2})" -f $runtimeProductName, $engineVersion, $engineEdition)
}

function Get-AssessmentPowerShellEdition {
    [CmdletBinding()]
    param()

    if ($PSVersionTable.PSEdition) {
        return [string]$PSVersionTable.PSEdition
    }

    return 'Desktop'
}

function Get-AssessmentPowerShellVersion {
    [CmdletBinding()]
    param()

    if ($PSVersionTable.PSVersion) {
        return [string]$PSVersionTable.PSVersion
    }

    return ''
}

function Get-AssessmentObjectPropertyValue {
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
                return $Object[$key]
            }
        }
    }

    foreach ($property in $Object.PSObject.Properties) {
        if ([string]::Equals([string]$property.Name, $Name, [System.StringComparison]::OrdinalIgnoreCase)) {
            return $property.Value
        }
    }

    return $null
}

function ConvertTo-AssessmentObjectArray {
    [CmdletBinding()]
    param([AllowNull()]$InputObject)

    if ($null -eq $InputObject) {
        return @()
    }

    if ($InputObject -is [string] -or $InputObject -is [System.Collections.IDictionary]) {
        return ,$InputObject
    }

    if ($InputObject -is [System.Array]) {
        return $InputObject
    }

    if ($InputObject -is [System.Collections.IEnumerable]) {
        $items = New-Object System.Collections.ArrayList
        foreach ($item in $InputObject) {
            [void]$items.Add($item)
        }

        return $items.ToArray()
    }

    return ,$InputObject
}

function ConvertTo-AssessmentBooleanFlag {
    [CmdletBinding()]
    param(
        [AllowNull()]$Value,
        [AllowNull()]$Default = $null
    )

    $values = @(
        ConvertTo-AssessmentObjectArray -InputObject $Value |
            Where-Object { $null -ne $_ }
    )

    if (@($values).Count -eq 0) {
        return $Default
    }

    if (@($values).Count -gt 1) {
        $recognized = @()
        foreach ($entry in @($values)) {
            $normalized = ConvertTo-AssessmentBooleanFlag -Value $entry -Default $null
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

    $text = ([string]$entry).Trim()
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

function Get-AssessmentStringArray {
    [CmdletBinding()]
    param([AllowNull()]$Items)

    @(
        ConvertTo-AssessmentObjectArray -InputObject $Items |
            Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } |
            ForEach-Object { [string]$_ } |
            Sort-Object -Unique
    )
}

function ConvertTo-AssessmentHashtable {
    [CmdletBinding()]
    param([AllowNull()]$InputObject)

    $table = @{}
    if ($null -eq $InputObject) {
        return $table
    }

    if ($InputObject -is [System.Collections.IDictionary]) {
        foreach ($key in $InputObject.Keys) {
            $table[[string]$key] = $InputObject[$key]
        }

        return $table
    }

    foreach ($property in $InputObject.PSObject.Properties) {
        $table[[string]$property.Name] = $property.Value
    }

    return $table
}

function Add-AssessmentListItems {
    [CmdletBinding()]
    param(
        [AllowNull()]$Collection,
        [AllowNull()]$Items
    )

    if ($null -eq $Collection) {
        return
    }

    foreach ($item in @(ConvertTo-AssessmentObjectArray -InputObject $Items)) {
        if ($null -ne $item) {
            [void]$Collection.Add($item)
        }
    }
}

function Get-AssessmentConnectedModulesSnapshot {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][System.Collections.IDictionary]$ConnectionResults
    )

    [ordered]@{
        Graph            = [bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $ConnectionResults['Graph'] -Name 'Connected') -Default $false)
        ExchangeOnline   = [bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $ConnectionResults['ExchangeOnline'] -Name 'Connected') -Default $false)
        SharePointOnline = [bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $ConnectionResults['SharePointOnline'] -Name 'Connected') -Default $false)
        MicrosoftTeams   = [bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $ConnectionResults['MicrosoftTeams'] -Name 'Connected') -Default $false)
        Teams            = [bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $ConnectionResults['Teams'] -Name 'Connected') -Default $false)
    }
}

function Get-AssessmentDeliverablePolicy {
    [CmdletBinding()]
    param(
        [ValidateSet('Strict', 'BestEffort')][string]$Mode
    )

    return [ordered]@{
        ExecutionMode                     = $Mode
        PublishJsonAlways                 = $true
        PublishWorkbookWhenDegraded       = $true
        PublishHtmlWhenDegraded           = [bool]($Mode -eq 'BestEffort')
        RequireFullCoverageForDeliverable = [bool]($Mode -eq 'Strict')
        PublishScoreWhenWithheld          = $false
        ScorePublishDependsOnScoringMode  = [bool]($Mode -eq 'Strict')
        WithholdScoreOnCoverageGap        = [bool]($Mode -eq 'Strict')
        WithholdScoreOnEngineFailure      = [bool]($Mode -eq 'Strict')
    }
}

function Get-AssessmentEvidencePolicy {
    [CmdletBinding()]
    param(
        [ValidateSet('Strict', 'BestEffort')][string]$Mode
    )

    return [ordered]@{
        RequireCompleteTenantEvidence         = [bool]($Mode -eq 'Strict')
        TreatCollectionFailuresAsCoverageGaps = $true
        TreatPartialEvidenceAsCoverageGap     = $true
        TreatMissingMetadataAsUnknown         = $true
        AllowSampledEvidence                  = $false
    }
}

function Get-AssessmentPowerShellExecutablePath {
    [CmdletBinding()]
    param()

    $candidate = Join-Path $PSHOME 'powershell.exe'
    if (Test-Path -Path $candidate -PathType Leaf) {
        return $candidate
    }

    $command = Get-Command -Name 'powershell.exe' -ErrorAction SilentlyContinue
    if ($command) {
        return $command.Source
    }

    throw 'powershell.exe could not be resolved. Child-process workload isolation requires Windows PowerShell.'
}

function Get-AssessmentModuleDiagnostic {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ModuleName,
        [Parameter(Mandatory)][bool]$Required,
        [Parameter(Mandatory)][string]$Workload
    )

    $availableModules = @(
        Get-Module -ListAvailable -Name $ModuleName -ErrorAction SilentlyContinue |
            Sort-Object Version -Descending
    )
    $selectedModule = $availableModules | Select-Object -First 1
    $installedVersions = @(
        foreach ($module in @($availableModules)) {
            [string]$module.Version
        }
    ) | Sort-Object -Unique

    $warnings = @()
    if ($availableModules.Count -gt 1) {
        $warnings += ('Multiple installed versions detected: {0}' -f (@($installedVersions) -join ', '))
    }

    [pscustomobject]@{
        ModuleName               = $ModuleName
        Workload                 = $Workload
        Required                 = [bool]$Required
        Status                   = if ($selectedModule) { 'Available' } else { 'Missing' }
        Available                = [bool]($null -ne $selectedModule)
        InstalledVersions        = @($installedVersions)
        SelectedVersion          = if ($selectedModule) { [string]$selectedModule.Version } else { '' }
        SelectedPath             = if ($selectedModule) { [string]$selectedModule.Path } else { '' }
        SelectedModuleBase       = if ($selectedModule) { [string]$selectedModule.ModuleBase } else { '' }
        MultipleVersionsDetected = [bool]($availableModules.Count -gt 1)
        Warnings                 = @($warnings)
    }
}

function Invoke-AssessmentPreflightValidation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][bool]$ExchangeEnabled,
        [Parameter(Mandatory)][bool]$SharePointEnabled,
        [Parameter(Mandatory)][bool]$TeamsEnabled
    )

    $moduleDiagnostics = @(
        Get-AssessmentModuleDiagnostic -ModuleName 'Microsoft.Graph.Authentication' -Required $true -Workload 'Graph'
        Get-AssessmentModuleDiagnostic -ModuleName 'ExchangeOnlineManagement' -Required $ExchangeEnabled -Workload 'Exchange Online'
        Get-AssessmentModuleDiagnostic -ModuleName 'Microsoft.Online.SharePoint.PowerShell' -Required $SharePointEnabled -Workload 'SharePoint Online'
        Get-AssessmentModuleDiagnostic -ModuleName 'MicrosoftTeams' -Required $TeamsEnabled -Workload 'Microsoft Teams'
    )

    $runtimeVersion = [version]$PSVersionTable.PSVersion
    $runtimeSupported = ($runtimeVersion -ge [version]'5.1')
    $blockingIssues = New-Object System.Collections.ArrayList
    if (-not $runtimeSupported) {
        [void]$blockingIssues.Add(("Windows PowerShell 5.1 or later is required. Current version: {0}" -f $runtimeVersion))
    }

    foreach ($moduleDiagnostic in @($moduleDiagnostics | Where-Object { $_.Required -and -not $_.Available })) {
        [void]$blockingIssues.Add(("Required module [{0}] for workload [{1}] is not installed." -f [string]$moduleDiagnostic.ModuleName, [string]$moduleDiagnostic.Workload))
    }

    $conflictRisks = New-Object System.Collections.ArrayList
    $loadedModuleNames = @(
        foreach ($moduleDiagnostic in @($moduleDiagnostics | Where-Object { $_.Available })) {
            [string]$moduleDiagnostic.ModuleName
        }
    )
    if (@($loadedModuleNames).Count -gt 1) {
        [void]$conflictRisks.Add([pscustomobject]@{
                RiskId      = 'CrossProcessIsolation'
                Severity    = 'Warning'
                Message     = 'Microsoft Graph, Exchange Online, Microsoft Teams, and SharePoint Online modules can conflict in a shared runspace. This run mitigates the risk by isolating each workload in a dedicated child PowerShell process.'
                Modules     = @($loadedModuleNames)
                Mitigation   = 'ChildProcessIsolation'
                TimestampUtc = Get-AssessmentTimestampUtc
            })
    }

    foreach ($moduleDiagnostic in @($moduleDiagnostics | Where-Object { $_.MultipleVersionsDetected })) {
        [void]$conflictRisks.Add([pscustomobject]@{
                RiskId      = 'MultipleModuleVersions'
                Severity    = 'Warning'
                Message     = ("Multiple installed versions were detected for [{0}]. The highest available version will be imported deterministically in the child process." -f [string]$moduleDiagnostic.ModuleName)
                Modules     = @([string]$moduleDiagnostic.ModuleName)
                Versions    = @($moduleDiagnostic.InstalledVersions)
                Mitigation   = 'DeterministicModulePathSelection'
                TimestampUtc = Get-AssessmentTimestampUtc
            })
    }

    [pscustomobject]@{
        TimestampUtc        = Get-AssessmentTimestampUtc
        Runtime             = [pscustomobject]@{
            EngineName        = Get-AssessmentRuntimeLabel
            PowerShellVersion = [string]$runtimeVersion
            Supported         = [bool]$runtimeSupported
            PowerShellPath    = Get-AssessmentPowerShellExecutablePath
        }
        ModuleDiagnostics   = @($moduleDiagnostics)
        ConflictRisks       = @($conflictRisks)
        BlockingIssues      = @($blockingIssues)
        HasBlockingIssues   = [bool]($blockingIssues.Count -gt 0)
        SelectedModulePaths = [ordered]@{
            Graph            = [string](Get-AssessmentObjectPropertyValue -Object ($moduleDiagnostics | Where-Object { $_.ModuleName -eq 'Microsoft.Graph.Authentication' } | Select-Object -First 1) -Name 'SelectedPath')
            ExchangeOnline   = [string](Get-AssessmentObjectPropertyValue -Object ($moduleDiagnostics | Where-Object { $_.ModuleName -eq 'ExchangeOnlineManagement' } | Select-Object -First 1) -Name 'SelectedPath')
            SharePointOnline = [string](Get-AssessmentObjectPropertyValue -Object ($moduleDiagnostics | Where-Object { $_.ModuleName -eq 'Microsoft.Online.SharePoint.PowerShell' } | Select-Object -First 1) -Name 'SelectedPath')
            MicrosoftTeams   = [string](Get-AssessmentObjectPropertyValue -Object ($moduleDiagnostics | Where-Object { $_.ModuleName -eq 'MicrosoftTeams' } | Select-Object -First 1) -Name 'SelectedPath')
        }
    }
}

function Import-AssessmentProjectModules {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$CoreModulePath,
        [Parameter(Mandatory)][string]$ContextModulePath,
        [Parameter(Mandatory)][string]$CollectorModulePath,
        [string]$ReportModulePath
    )

    foreach ($modulePath in @($CoreModulePath, $ContextModulePath, $CollectorModulePath)) {
        Import-Module $modulePath -Force -DisableNameChecking -ErrorAction Stop | Out-Null
    }

    if (-not [string]::IsNullOrWhiteSpace($ReportModulePath) -and (Test-Path -Path $ReportModulePath -PathType Leaf)) {
        Import-Module $ReportModulePath -Force -DisableNameChecking -ErrorAction Stop | Out-Null
    }
}

function Import-AssessmentSelectedModule {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$SelectedPath
    )

    if ([string]::IsNullOrWhiteSpace($SelectedPath) -or -not (Test-Path -Path $SelectedPath -PathType Leaf)) {
        throw ("Resolved module path is not usable: {0}" -f $SelectedPath)
    }

    Import-Module $SelectedPath -Force -ErrorAction Stop | Out-Null
    return (
        Get-Module |
            Where-Object { [string]$_.Path -eq $SelectedPath -or [string]$_.ModuleBase -eq (Split-Path -Path $SelectedPath -Parent) } |
            Select-Object -First 1
    )
}

function Get-AssessmentTenantMetadataDetails {
    [CmdletBinding()]
    param(
        [AllowNull()][object]$GraphContext = $null
    )

    $tenantMetadataHelper = Get-Command -Name 'Get-AssessmentTenantMetadata' -ErrorAction SilentlyContinue
    if ($tenantMetadataHelper) {
        $tenantMetadata = if ($tenantMetadataHelper.Parameters.ContainsKey('GraphContext')) {
            & $tenantMetadataHelper -GraphContext $GraphContext
        }
        else {
            & $tenantMetadataHelper
        }

        $resolvedInitialDomain = ''
        try {
            $tenantResponse = Invoke-MgGraphRequest -Method GET -Uri 'v1.0/organization?$select=id,displayName,verifiedDomains' -OutputType PSObject -ErrorAction Stop
            $tenantObject = $tenantResponse.value | Select-Object -First 1
            foreach ($domain in @($tenantObject.verifiedDomains)) {
                if ($domain.PSObject.Properties.Name -contains 'isInitial' -and [bool]$domain.isInitial) {
                    $resolvedInitialDomain = [string]$domain.name
                    break
                }
            }
        }
        catch {
        }

        return [pscustomobject]@{
            TenantObject = [pscustomobject]@{
                id          = [string]$tenantMetadata.TenantId
                displayName = [string]$tenantMetadata.TenantName
            }
            PrimaryDomain = [string]$tenantMetadata.PrimaryDomain
            InitialDomain = $resolvedInitialDomain
        }
    }

    $tenantResponse = Invoke-MgGraphRequest -Method GET -Uri 'v1.0/organization?$select=id,displayName,verifiedDomains' -OutputType PSObject -ErrorAction Stop
    $tenantObject = $tenantResponse.value | Select-Object -First 1
    $resolvedPrimaryDomain = ''
    $resolvedInitialDomain = ''

    foreach ($domain in @($tenantObject.verifiedDomains)) {
        if ($domain.PSObject.Properties.Name -contains 'isInitial' -and [bool]$domain.isInitial) {
            $resolvedInitialDomain = [string]$domain.name
        }

        if ([string]::IsNullOrWhiteSpace($resolvedPrimaryDomain) -and $domain.PSObject.Properties.Name -contains 'isDefault' -and [bool]$domain.isDefault) {
            $resolvedPrimaryDomain = [string]$domain.name
        }
    }

    if ([string]::IsNullOrWhiteSpace($resolvedInitialDomain)) {
        foreach ($domain in @($tenantObject.verifiedDomains)) {
            if ([string]$domain.name -like '*.onmicrosoft.com') {
                $resolvedInitialDomain = [string]$domain.name
                break
            }
        }
    }

    if ([string]::IsNullOrWhiteSpace($resolvedPrimaryDomain) -and @($tenantObject.verifiedDomains).Count -gt 0) {
        $resolvedPrimaryDomain = [string]$tenantObject.verifiedDomains[0].name
    }

    return [pscustomobject]@{
        TenantObject  = $tenantObject
        PrimaryDomain = $resolvedPrimaryDomain
        InitialDomain = $resolvedInitialDomain
    }
}

function Normalize-ConnectionStatusRecord {
    [CmdletBinding()]
    param(
        [AllowNull()]$Record,
        [Parameter(Mandatory)]$Fallback
    )

    $workload = [string](Get-AssessmentObjectPropertyValue -Object $Record -Name 'Workload')
    if ([string]::IsNullOrWhiteSpace($workload)) {
        $workload = [string](Get-AssessmentObjectPropertyValue -Object $Fallback -Name 'Workload')
    }

    $moduleName = [string](Get-AssessmentObjectPropertyValue -Object $Record -Name 'ModuleName')
    if ([string]::IsNullOrWhiteSpace($moduleName)) {
        $moduleName = [string](Get-AssessmentObjectPropertyValue -Object $Fallback -Name 'ModuleName')
    }

    $authMode = [string](Get-AssessmentObjectPropertyValue -Object $Record -Name 'AuthMode')
    if ([string]::IsNullOrWhiteSpace($authMode)) {
        $authMode = [string](Get-AssessmentObjectPropertyValue -Object $Fallback -Name 'AuthMode')
    }

    $required = [bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $Record -Name 'Required') -Default (ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $Fallback -Name 'Required') -Default $false))
    $target = [string](Get-AssessmentObjectPropertyValue -Object $Record -Name 'Target')
    if ([string]::IsNullOrWhiteSpace($target)) {
        $target = [string](Get-AssessmentObjectPropertyValue -Object $Fallback -Name 'Target')
    }

    $normalized = New-ConnectionStatusRecord -Workload $workload -ModuleName $moduleName -AuthMode $authMode -Required $required -Target $target
    $normalized.Attempted = [bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $Record -Name 'Attempted') -Default (ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $Fallback -Name 'Attempted') -Default $false))
    $normalized.Connected = [bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $Record -Name 'Connected') -Default (ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $Fallback -Name 'Connected') -Default $false))
    $normalized.FailureMessage = [string](Get-AssessmentObjectPropertyValue -Object $Record -Name 'FailureMessage')
    if ([string]::IsNullOrWhiteSpace($normalized.FailureMessage)) {
        $normalized.FailureMessage = [string](Get-AssessmentObjectPropertyValue -Object $Fallback -Name 'FailureMessage')
    }
    $normalized.ExceptionType = [string](Get-AssessmentObjectPropertyValue -Object $Record -Name 'ExceptionType')
    if ([string]::IsNullOrWhiteSpace($normalized.ExceptionType)) {
        $normalized.ExceptionType = [string](Get-AssessmentObjectPropertyValue -Object $Fallback -Name 'ExceptionType')
    }
    $normalized.ReusedSession = [bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $Record -Name 'ReusedSession') -Default (ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $Fallback -Name 'ReusedSession') -Default $false))
    $normalized.ResolutionSource = [string](Get-AssessmentObjectPropertyValue -Object $Record -Name 'ResolutionSource')
    if ([string]::IsNullOrWhiteSpace($normalized.ResolutionSource)) {
        $normalized.ResolutionSource = [string](Get-AssessmentObjectPropertyValue -Object $Fallback -Name 'ResolutionSource')
    }
    $normalized.IsGuessed = [bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $Record -Name 'IsGuessed') -Default (ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $Fallback -Name 'IsGuessed') -Default $false))
    $normalized.CandidateTargets = @(
        @(Get-AssessmentStringArray -Items (Get-AssessmentObjectPropertyValue -Object $Fallback -Name 'CandidateTargets')) +
        @(Get-AssessmentStringArray -Items (Get-AssessmentObjectPropertyValue -Object $Record -Name 'CandidateTargets'))
    ) | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } | Sort-Object -Unique
    $normalized.AttemptedAuthMethods = @(
        @(Get-AssessmentStringArray -Items (Get-AssessmentObjectPropertyValue -Object $Fallback -Name 'AttemptedAuthMethods')) +
        @(Get-AssessmentStringArray -Items (Get-AssessmentObjectPropertyValue -Object $Record -Name 'AttemptedAuthMethods'))
    ) | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } | Sort-Object -Unique
    $normalized.AttemptFailures = @(
        ConvertTo-AssessmentObjectArray -InputObject (Get-AssessmentObjectPropertyValue -Object $Record -Name 'AttemptFailures')
    )
    if (@($normalized.AttemptFailures).Count -eq 0) {
        $normalized.AttemptFailures = @(
            ConvertTo-AssessmentObjectArray -InputObject (Get-AssessmentObjectPropertyValue -Object $Fallback -Name 'AttemptFailures')
        )
    }
    $normalized.TimestampUtc = [string](Get-AssessmentObjectPropertyValue -Object $Record -Name 'TimestampUtc')
    if ([string]::IsNullOrWhiteSpace($normalized.TimestampUtc)) {
        $normalized.TimestampUtc = [string](Get-AssessmentObjectPropertyValue -Object $Fallback -Name 'TimestampUtc')
    }
    $normalized.Scopes = Get-AssessmentStringArray -Items (Get-AssessmentObjectPropertyValue -Object $Record -Name 'Scopes')
    if (@($normalized.Scopes).Count -eq 0) {
        $normalized.Scopes = Get-AssessmentStringArray -Items (Get-AssessmentObjectPropertyValue -Object $Fallback -Name 'Scopes')
    }
    $normalized.ModuleVersion = [string](Get-AssessmentObjectPropertyValue -Object $Record -Name 'ModuleVersion')
    if ([string]::IsNullOrWhiteSpace($normalized.ModuleVersion)) {
        $normalized.ModuleVersion = [string](Get-AssessmentObjectPropertyValue -Object $Fallback -Name 'ModuleVersion')
    }
    $normalized.SessionReset = [string](Get-AssessmentObjectPropertyValue -Object $Record -Name 'SessionReset')
    if ([string]::IsNullOrWhiteSpace($normalized.SessionReset)) {
        $normalized.SessionReset = [string](Get-AssessmentObjectPropertyValue -Object $Fallback -Name 'SessionReset')
    }
    $normalized.SessionResetMessage = [string](Get-AssessmentObjectPropertyValue -Object $Record -Name 'SessionResetMessage')
    if ([string]::IsNullOrWhiteSpace($normalized.SessionResetMessage)) {
        $normalized.SessionResetMessage = [string](Get-AssessmentObjectPropertyValue -Object $Fallback -Name 'SessionResetMessage')
    }

    return $normalized
}

function New-AssessmentCoverageFinding {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Id,
        [Parameter(Mandatory)][string]$Title,
        [Parameter(Mandatory)][string]$WhyItMatters,
        [Parameter(Mandatory)][string]$Category,
        [Parameter(Mandatory)][string]$Source,
        [Parameter(Mandatory)][string]$ZeroTrustPillar,
        [string]$ZeroTrustPrinciple = '',
        [string]$RemediationKey = 'ENGINE-ERROR',
        [string]$FailureType = 'EngineFailure',
        [string]$Stage = 'EngineExecution',
        [string]$ErrorText = ''
    )

    $finding = New-AssessmentFinding `
        -Id $Id `
        -Title $Title `
        -Severity 'Medium' `
        -Status 'Error' `
        -Evidence ([pscustomobject]@{
                Error           = $ErrorText
                FailureType     = $FailureType
                CoverageFailure = $true
                Stage           = $Stage
            }) `
        -WhyItMatters $WhyItMatters `
        -RemediationKey $RemediationKey `
        -ZeroTrustPillar $ZeroTrustPillar `
        -ZeroTrustPrinciple $ZeroTrustPrinciple `
        -ScoreWeight 0 `
        -Category $Category `
        -Source $Source

    return (Set-AssessmentFindingMetadata `
            -Finding $finding `
            -Metadata (New-AssessmentEvidenceMetadata `
                -EvidenceQuality 'IncompleteEvidence' `
                -FindingType 'CoverageFailure' `
                -ScoreEligibility 'CoverageOnly' `
                -CoverageState 'Failed' `
                -EvidenceState 'Unavailable' `
                -CoverageFailures @([pscustomobject]@{
                        FindingId = $Id
                        Reason    = $ErrorText
                        Stage     = $Stage
                        Type      = $FailureType
                    }) `
                -CollectionTimestampUtc (Get-AssessmentTimestampUtc)))
}

function Normalize-AssessmentFinding {
    [CmdletBinding()]
    param(
        [AllowNull()]$Finding,
        [string]$DefaultCategory = '',
        [string]$DefaultSource = '',
        [string]$DefaultZeroTrustPillar = '',
        [string]$DefaultZeroTrustPrinciple = ''
    )

    if ($null -eq $Finding) {
        return $null
    }

    $validSeverities = @('Critical', 'High', 'Medium', 'Low', 'Informational')
    $validStatuses = @('Failed', 'Review', 'Passed', 'NotApplicable', 'Error')
    $validCategories = @('Tenant Hygiene', 'Conditional Access', 'Privileged Access', 'Authentication Methods', 'Application Governance', 'Data Protection', 'Network Security', 'Device Security', 'Hybrid Identity', 'Infrastructure', 'Email Security', 'Collaboration Security', 'Threat Protection', '')
    $validSources = @('Bench', 'CAP', 'Roles', 'Apps', 'Infra', 'EXO', 'SPO', 'Teams', 'Defender', '')
    $validPillars = @('Devices', 'Applications', 'Network', 'Infrastructure', 'Data', '')
    $validPrinciples = @('Verify Explicitly', 'Use Least Privilege', 'Assume Breach', '')

    $id = [string](Get-AssessmentObjectPropertyValue -Object $Finding -Name 'Id')
    if ([string]::IsNullOrWhiteSpace($id)) {
        $id = if (-not [string]::IsNullOrWhiteSpace($DefaultSource)) {
            '{0}-ERROR' -f $DefaultSource.ToUpperInvariant()
        }
        else {
            'ENGINE-ERROR'
        }
    }

    $title = [string](Get-AssessmentObjectPropertyValue -Object $Finding -Name 'Title')
    if ([string]::IsNullOrWhiteSpace($title)) {
        $title = $id
    }

    $severity = [string](Get-AssessmentObjectPropertyValue -Object $Finding -Name 'Severity')
    if ($validSeverities -notcontains $severity) {
        $severity = if ($id -like '*-ERROR') { 'Medium' } else { 'Informational' }
    }

    $status = [string](Get-AssessmentObjectPropertyValue -Object $Finding -Name 'Status')
    if ($validStatuses -notcontains $status) {
        $status = if ($id -like '*-ERROR') { 'Error' } else { 'Review' }
    }

    $evidence = Get-AssessmentObjectPropertyValue -Object $Finding -Name 'Evidence'
    if ($null -eq $evidence) {
        $evidence = [pscustomobject]@{}
    }

    $whyItMatters = [string](Get-AssessmentObjectPropertyValue -Object $Finding -Name 'WhyItMatters')
    if ([string]::IsNullOrWhiteSpace($whyItMatters)) {
        $whyItMatters = 'This finding was normalized after collection because the source result did not retain a complete schema during serialization.'
    }

    $remediationKey = [string](Get-AssessmentObjectPropertyValue -Object $Finding -Name 'RemediationKey')
    if ([string]::IsNullOrWhiteSpace($remediationKey)) {
        $remediationKey = 'ENGINE-ERROR'
    }

    $category = [string](Get-AssessmentObjectPropertyValue -Object $Finding -Name 'Category')
    if ($validCategories -notcontains $category) {
        $category = if ($validCategories -contains $DefaultCategory) { $DefaultCategory } else { '' }
    }

    $source = [string](Get-AssessmentObjectPropertyValue -Object $Finding -Name 'Source')
    if ($validSources -notcontains $source) {
        $source = if ($validSources -contains $DefaultSource) { $DefaultSource } else { '' }
    }

    $zeroTrustPillar = [string](Get-AssessmentObjectPropertyValue -Object $Finding -Name 'ZeroTrustPillar')
    if ($validPillars -notcontains $zeroTrustPillar) {
        $zeroTrustPillar = if ($validPillars -contains $DefaultZeroTrustPillar) { $DefaultZeroTrustPillar } else { '' }
    }

    $zeroTrustPrinciple = [string](Get-AssessmentObjectPropertyValue -Object $Finding -Name 'ZeroTrustPrinciple')
    if ($validPrinciples -notcontains $zeroTrustPrinciple) {
        $zeroTrustPrinciple = if ($validPrinciples -contains $DefaultZeroTrustPrinciple) { $DefaultZeroTrustPrinciple } else { '' }
    }

    $scoreWeight = 0
    try {
        $scoreWeight = [int](Get-AssessmentObjectPropertyValue -Object $Finding -Name 'ScoreWeight')
    }
    catch {
        $scoreWeight = 0
    }
    if ($scoreWeight -lt 0) {
        $scoreWeight = 0
    }

    $scopeExcluded = [bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $Finding -Name 'ScopeExcluded') -Default $false)
    $affectedObjects = Get-AssessmentStringArray -Items (Get-AssessmentObjectPropertyValue -Object $Finding -Name 'AffectedObjects')

    $normalized = New-AssessmentFinding `
        -Id $id `
        -Title $title `
        -Severity $severity `
        -Status $status `
        -Evidence $evidence `
        -WhyItMatters $whyItMatters `
        -RemediationKey $remediationKey `
        -Category $category `
        -AffectedObjects @($affectedObjects) `
        -Source $source `
        -ZeroTrustPillar $zeroTrustPillar `
        -ZeroTrustPrinciple $zeroTrustPrinciple `
        -ScoreWeight $scoreWeight `
        -ScopeExcluded $scopeExcluded

    $metadata = New-AssessmentEvidenceMetadata `
        -EvidenceQuality ([string](Get-AssessmentObjectPropertyValue -Object $Finding -Name 'EvidenceQuality')) `
        -FindingType ([string](Get-AssessmentObjectPropertyValue -Object $Finding -Name 'FindingType')) `
        -ScoreEligibility ([string](Get-AssessmentObjectPropertyValue -Object $Finding -Name 'ScoreEligibility')) `
        -CoverageState ([string](Get-AssessmentObjectPropertyValue -Object $Finding -Name 'CoverageState')) `
        -EvidenceState ([string](Get-AssessmentObjectPropertyValue -Object $Finding -Name 'EvidenceState')) `
        -ManualReviewRequired ([bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $Finding -Name 'ManualReviewRequired') -Default $false)) `
        -ManualReviewNote ([string](Get-AssessmentObjectPropertyValue -Object $Finding -Name 'ManualReviewNote')) `
        -CoverageFailures @(ConvertTo-AssessmentObjectArray -InputObject (Get-AssessmentObjectPropertyValue -Object $Finding -Name 'CoverageFailures')) `
        -CollectionWarnings (Get-AssessmentStringArray -Items (Get-AssessmentObjectPropertyValue -Object $Finding -Name 'CollectionWarnings')) `
        -ObjectIdentifiers (Get-AssessmentStringArray -Items (Get-AssessmentObjectPropertyValue -Object $Finding -Name 'ObjectIdentifiers')) `
        -CollectionTimestampUtc ([string](Get-AssessmentObjectPropertyValue -Object $Finding -Name 'CollectionTimestampUtc'))

    return (Set-AssessmentFindingMetadata -Finding $normalized -Metadata $metadata)
}

function Normalize-AssessmentFindingCollection {
    [CmdletBinding()]
    param(
        [AllowNull()]$Findings,
        [string]$DefaultCategory = '',
        [string]$DefaultSource = '',
        [string]$DefaultZeroTrustPillar = '',
        [string]$DefaultZeroTrustPrinciple = ''
    )

    $normalizedFindings = @()
    foreach ($finding in @(ConvertTo-AssessmentObjectArray -InputObject $Findings)) {
        $normalizedFinding = Normalize-AssessmentFinding `
            -Finding $finding `
            -DefaultCategory $DefaultCategory `
            -DefaultSource $DefaultSource `
            -DefaultZeroTrustPillar $DefaultZeroTrustPillar `
            -DefaultZeroTrustPrinciple $DefaultZeroTrustPrinciple
        if ($null -ne $normalizedFinding) {
            $normalizedFindings += $normalizedFinding
        }
    }

    return @($normalizedFindings)
}

function Write-AssessmentStructuredJson {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$InputObject,
        [Parameter(Mandatory)][string]$Path
    )

    $InputObject | ConvertTo-Json -Depth 20 | Set-Content -Path $Path -Encoding UTF8
}

function Read-AssessmentStructuredJson {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path
    )

    if (-not (Test-Path -Path $Path -PathType Leaf)) {
        throw ("Structured JSON file was not found: {0}" -f $Path)
    }

    return (Get-Content -Path $Path -Raw -Encoding UTF8 | ConvertFrom-Json)
}

function Invoke-AssessmentConnectionAttemptSet {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$ConnectionStatus,
        [Parameter(Mandatory)][object[]]$AttemptDefinitions,
        [Parameter(Mandatory)][scriptblock]$ConnectAction,
        [Parameter(Mandatory)][string]$FailureMessage
    )

    $attemptResults = @()
    foreach ($attemptDefinition in @(ConvertTo-AssessmentObjectArray -InputObject $AttemptDefinitions)) {
        $methodName = [string](Get-AssessmentObjectPropertyValue -Object $attemptDefinition -Name 'Name')
        $authMode = [string](Get-AssessmentObjectPropertyValue -Object $attemptDefinition -Name 'AuthMode')
        $supported = [bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $attemptDefinition -Name 'Supported') -Default $false)
        $parameters = ConvertTo-AssessmentHashtable -InputObject (Get-AssessmentObjectPropertyValue -Object $attemptDefinition -Name 'Parameters')

        $ConnectionStatus.AttemptedAuthMethods = @($ConnectionStatus.AttemptedAuthMethods + $methodName)

        if (-not $supported) {
            $attemptResults += [pscustomobject]@{
                Method    = $methodName
                AuthMode  = $authMode
                Supported = $false
                Succeeded = $false
                ErrorText = 'Skipped because the installed module does not support the required browser-based parameter set.'
            }
            continue
        }

        try {
            & $ConnectAction $parameters
            $ConnectionStatus.AuthMode = $authMode
            $attemptResults += [pscustomobject]@{
                Method    = $methodName
                AuthMode  = $authMode
                Supported = $true
                Succeeded = $true
                ErrorText = ''
            }
            $ConnectionStatus.AttemptFailures = @(
                foreach ($attemptResult in @($attemptResults | Where-Object { -not [bool]$_.Succeeded })) {
                    $attemptResult
                }
            )

            return [pscustomobject]@{
                Connected      = $true
                AttemptResults = @($attemptResults)
            }
        }
        catch {
            $attemptResults += [pscustomobject]@{
                Method    = $methodName
                AuthMode  = $authMode
                Supported = $true
                Succeeded = $false
                ErrorText = Get-ErrorRecordText -ErrorRecord $_
            }
        }
    }

    $ConnectionStatus.AttemptFailures = @(
        foreach ($attemptResult in @($attemptResults | Where-Object { -not [bool]$_.Succeeded })) {
            $attemptResult
        }
    )

    throw $FailureMessage
}

function Invoke-AssessmentChildEngine {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][hashtable]$Engine,
        [Parameter(Mandatory)][object]$Context,
        [Parameter(Mandatory)][System.Collections.IList]$RunFailures,
        [Parameter(Mandatory)][System.Collections.IList]$CoverageFailures
    )

    $results = @()
    try {
        if (-not (Get-Command -Name ([string]$Engine.Command) -ErrorAction SilentlyContinue)) {
            . ([string]$Engine.Path)
        }

        $results = @(& ([string]$Engine.Command) -Context $Context)
    }
    catch {
        $engineFailure = New-AssessmentFailureRecord `
            -FailureType 'EngineFailure' `
            -Stage 'EngineExecution' `
            -Workload ([string]$Engine.Name) `
            -ModuleName ([string]$Engine.ModuleName) `
            -EngineName ([string]$Engine.Name) `
            -Source ([string]$Engine.Source) `
            -Message $_.Exception.Message `
            -ErrorRecord $_
        [void]$RunFailures.Add($engineFailure)
        [void]$CoverageFailures.Add($engineFailure)

        return @(
            New-AssessmentCoverageFinding `
                -Id ([string]$Engine.ErrorId) `
                -Title ("{0} engine coverage failure" -f [string]$Engine.Name) `
                -WhyItMatters 'The engine stopped before it could finish, so this workload cannot be treated as fully assessed in this run.' `
                -Category ([string]$Engine.Category) `
                -Source ([string]$Engine.Source) `
                -ZeroTrustPillar ([string]$Engine.ZeroTrustPillar) `
                -FailureType 'EngineFailure' `
                -Stage 'EngineExecution' `
                -ErrorText $_.Exception.Message
        )
    }

    if (-not $results) {
        return @()
    }

    try {
        $normalizedResults = Normalize-AssessmentFindingCollection `
            -Findings @($results) `
            -DefaultCategory ([string]$Engine.Category) `
            -DefaultSource ([string]$Engine.Source) `
            -DefaultZeroTrustPillar ([string]$Engine.ZeroTrustPillar)
        Test-FindingContract -Findings @($normalizedResults) | Out-Null
        return @($normalizedResults)
    }
    catch {
        $contractFailure = New-AssessmentFailureRecord `
            -FailureType 'ContractValidationFailure' `
            -Stage 'FindingContractValidation' `
            -Workload ([string]$Engine.Name) `
            -ModuleName ([string]$Engine.ModuleName) `
            -EngineName ([string]$Engine.Name) `
            -Source ([string]$Engine.Source) `
            -Message $_.Exception.Message `
            -ErrorRecord $_
        [void]$RunFailures.Add($contractFailure)
        [void]$CoverageFailures.Add($contractFailure)

        return @(
            New-AssessmentCoverageFinding `
                -Id ([string]$Engine.ErrorId) `
                -Title ("{0} findings failed contract validation" -f [string]$Engine.Name) `
                -WhyItMatters 'The engine returned data that did not satisfy the assessment finding contract, so the workload coverage cannot be trusted for delivery.' `
                -Category ([string]$Engine.Category) `
                -Source ([string]$Engine.Source) `
                -ZeroTrustPillar ([string]$Engine.ZeroTrustPillar) `
                -FailureType 'ContractValidationFailure' `
                -Stage 'FindingContractValidation' `
                -ErrorText $_.Exception.Message
        )
    }
}

function New-AssessmentFallbackContext {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$TenantId,
        [Parameter(Mandatory)][AllowEmptyString()][string]$TenantName,
        [Parameter(Mandatory)][AllowEmptyString()][string]$PrimaryDomain,
        [Parameter(Mandatory)][string]$OutputPath,
        [Parameter(Mandatory)][string]$RawOutputPath,
        [Parameter(Mandatory)][string]$HtmlOutputPath,
        [Parameter(Mandatory)][hashtable]$RemediationMap,
        [Parameter(Mandatory)]$ConnectedModules,
        [Parameter(Mandatory)]$ConnectionResults,
        [Parameter(Mandatory)][ValidateSet('Strict', 'BestEffort')][string]$ExecutionMode
    )

    $effectiveTenantName = if ([string]::IsNullOrWhiteSpace($TenantName)) { $TenantId } else { $TenantName }
    $effectivePrimaryDomain = if ([string]::IsNullOrWhiteSpace($PrimaryDomain)) { $TenantId } else { $PrimaryDomain }

    $contextParameters = @{
        GraphContext      = $null
        TenantId          = $TenantId
        TenantName        = $effectiveTenantName
        TenantPrimaryDomain = $effectivePrimaryDomain
        OutputPath        = $OutputPath
        RawOutputPath     = $RawOutputPath
        HtmlOutputPath    = $HtmlOutputPath
        RemediationMap    = $RemediationMap
        ConnectedModules  = $ConnectedModules
        ConnectionResults = $ConnectionResults
        ExecutionMode     = $ExecutionMode
        ScoringMode       = $ExecutionMode
        DeliverablePolicy = Get-AssessmentDeliverablePolicy -Mode $ExecutionMode
        EvidencePolicy    = Get-AssessmentEvidencePolicy -Mode $ExecutionMode
    }

    return (Invoke-CompatibleAssessmentCommand -Name 'New-AssessmentContext' -Parameters $contextParameters)
}

function New-NormalizedAssessmentContext {
    [CmdletBinding()]
    param(
        [AllowNull()]$Template,
        [Parameter(Mandatory)][string]$TenantId,
        [Parameter(Mandatory)][AllowEmptyString()][string]$TenantName,
        [Parameter(Mandatory)][AllowEmptyString()][string]$PrimaryDomain,
        [Parameter(Mandatory)][AllowEmptyString()][string]$InitialDomain,
        [Parameter(Mandatory)][string]$OutputPath,
        [Parameter(Mandatory)][string]$RawOutputPath,
        [Parameter(Mandatory)][string]$HtmlOutputPath,
        [Parameter(Mandatory)][hashtable]$RemediationMap,
        [Parameter(Mandatory)][System.Collections.IDictionary]$ConnectionResults,
        [Parameter(Mandatory)][ValidateSet('Strict', 'BestEffort')][string]$ExecutionMode
    )

    $effectiveTenantName = if ([string]::IsNullOrWhiteSpace($TenantName)) { $TenantId } else { $TenantName }
    $effectivePrimaryDomain = if ([string]::IsNullOrWhiteSpace($PrimaryDomain)) { $TenantId } else { $PrimaryDomain }

    if ($null -eq $Template) {
        $fallbackContext = New-AssessmentFallbackContext `
            -TenantId $TenantId `
            -TenantName $effectiveTenantName `
            -PrimaryDomain $effectivePrimaryDomain `
            -OutputPath $OutputPath `
            -RawOutputPath $RawOutputPath `
            -HtmlOutputPath $HtmlOutputPath `
            -RemediationMap $RemediationMap `
            -ConnectedModules (Get-AssessmentConnectedModulesSnapshot -ConnectionResults $ConnectionResults) `
            -ConnectionResults $ConnectionResults `
            -ExecutionMode $ExecutionMode
        $fallbackContext | Add-Member -NotePropertyName 'TenantInitialDomain' -NotePropertyValue $InitialDomain -Force
        return $fallbackContext
    }

    $templateCache = @{}
    $templateCacheSource = Get-AssessmentObjectPropertyValue -Object $Template -Name 'Cache'
    if ($templateCacheSource -is [System.Collections.IDictionary]) {
        foreach ($entry in $templateCacheSource.GetEnumerator()) {
            $templateCache[[string]$entry.Key] = $entry.Value
        }
    }
    elseif ($null -ne $templateCacheSource) {
        foreach ($property in $templateCacheSource.PSObject.Properties) {
            $templateCache[[string]$property.Name] = $property.Value
        }
    }

    $context = [pscustomobject]@{
        TenantId            = if ([string]::IsNullOrWhiteSpace([string](Get-AssessmentObjectPropertyValue -Object $Template -Name 'TenantId'))) { $TenantId } else { [string](Get-AssessmentObjectPropertyValue -Object $Template -Name 'TenantId') }
        TenantName          = if ([string]::IsNullOrWhiteSpace([string](Get-AssessmentObjectPropertyValue -Object $Template -Name 'TenantName'))) { $effectiveTenantName } else { [string](Get-AssessmentObjectPropertyValue -Object $Template -Name 'TenantName') }
        TenantPrimaryDomain = if ([string]::IsNullOrWhiteSpace([string](Get-AssessmentObjectPropertyValue -Object $Template -Name 'TenantPrimaryDomain'))) { $effectivePrimaryDomain } else { [string](Get-AssessmentObjectPropertyValue -Object $Template -Name 'TenantPrimaryDomain') }
        TenantInitialDomain = $InitialDomain
        OutputPath          = $OutputPath
        RawOutputPath       = $RawOutputPath
        HtmlOutputPath      = $HtmlOutputPath
        RemediationMap      = $RemediationMap
        GraphContext        = Get-AssessmentObjectPropertyValue -Object $Template -Name 'GraphContext'
        ConnectedModules    = Get-AssessmentConnectedModulesSnapshot -ConnectionResults $ConnectionResults
        ConnectionResults   = $ConnectionResults
        ExecutionMode       = $ExecutionMode
        ScoringMode         = $ExecutionMode
        DeliverablePolicy   = Get-AssessmentDeliverablePolicy -Mode $ExecutionMode
        EvidencePolicy      = Get-AssessmentEvidencePolicy -Mode $ExecutionMode
        RunStatus           = [string](Get-AssessmentObjectPropertyValue -Object $Template -Name 'RunStatus')
        DeliverableReady    = [bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $Template -Name 'DeliverableReady') -Default $true)
        ScorePublishable    = [bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $Template -Name 'ScorePublishable') -Default $true)
        LicenseInfo         = Get-AssessmentObjectPropertyValue -Object $Template -Name 'LicenseInfo'
        FeatureFlags        = Get-AssessmentObjectPropertyValue -Object $Template -Name 'FeatureFlags'
        M365FeatureFlags    = Get-AssessmentObjectPropertyValue -Object $Template -Name 'M365FeatureFlags'
        Cache               = $templateCache
        CreatedAtUtc        = if ([string]::IsNullOrWhiteSpace([string](Get-AssessmentObjectPropertyValue -Object $Template -Name 'CreatedAtUtc'))) { Get-AssessmentTimestampUtc } else { [string](Get-AssessmentObjectPropertyValue -Object $Template -Name 'CreatedAtUtc') }
    }

    return $context
}

function New-AssessmentChildResultSkeleton {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Workload
    )

    [pscustomobject]@{
        SchemaVersion    = 1
        Workload         = $Workload
        ChildSucceeded   = $false
        Runtime          = [pscustomobject]@{
            EngineName        = Get-AssessmentRuntimeLabel
            PowerShellVersion = [string]$PSVersionTable.PSVersion
            TimestampUtc      = Get-AssessmentTimestampUtc
        }
        Timings          = [pscustomobject]@{
            StartedAtUtc = Get-AssessmentTimestampUtc
            CompletedAtUtc = $null
            DurationMs   = 0
        }
        ConnectionResults = [ordered]@{}
        RunFailures      = @()
        CoverageFailures = @()
        DependencyDiagnostics = @()
        Findings         = @()
        Metadata         = [pscustomobject]@{}
        RunWarnings      = @()
        RunErrors        = @()
    }
}

function Get-DefenderEvidenceWithEXOSupplement {
    [CmdletBinding()]
    param(
        [AllowNull()]$BaselineEvidence = $null
    )

    $result = [ordered]@{
        DefenderCollected        = [bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $BaselineEvidence -Name 'DefenderCollected') -Default $false)
        SecureScoreCollected     = [bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $BaselineEvidence -Name 'SecureScoreCollected') -Default $false)
        ControlProfilesCollected = [bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $BaselineEvidence -Name 'ControlProfilesCollected') -Default $false)
        PresetPoliciesCollected  = [bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $BaselineEvidence -Name 'PresetPoliciesCollected') -Default $false)
        AtpPolicyCollected       = [bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $BaselineEvidence -Name 'AtpPolicyCollected') -Default $false)
        ZapCollected             = [bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $BaselineEvidence -Name 'ZapCollected') -Default $false)
        CollectionWarnings       = @(Get-AssessmentStringArray -Items (Get-AssessmentObjectPropertyValue -Object $BaselineEvidence -Name 'CollectionWarnings'))
        CollectionWarningDetails = @(
            ConvertTo-AssessmentObjectArray -InputObject (Get-AssessmentObjectPropertyValue -Object $BaselineEvidence -Name 'CollectionWarningDetails')
        )
        SecureScore              = Get-AssessmentObjectPropertyValue -Object $BaselineEvidence -Name 'SecureScore'
        CurrentScore             = Get-AssessmentObjectPropertyValue -Object $BaselineEvidence -Name 'CurrentScore'
        MaxScore                 = Get-AssessmentObjectPropertyValue -Object $BaselineEvidence -Name 'MaxScore'
        AverageComparativeScores = @(
            ConvertTo-AssessmentObjectArray -InputObject (Get-AssessmentObjectPropertyValue -Object $BaselineEvidence -Name 'AverageComparativeScores')
        )
        ControlProfiles          = @(
            ConvertTo-AssessmentObjectArray -InputObject (Get-AssessmentObjectPropertyValue -Object $BaselineEvidence -Name 'ControlProfiles')
        )
        PresetPolicies           = @(
            ConvertTo-AssessmentObjectArray -InputObject (Get-AssessmentObjectPropertyValue -Object $BaselineEvidence -Name 'PresetPolicies')
        )
        AtpPolicy                = Get-AssessmentObjectPropertyValue -Object $BaselineEvidence -Name 'AtpPolicy'
        ZapPolicy                = Get-AssessmentObjectPropertyValue -Object $BaselineEvidence -Name 'ZapPolicy'
        ExchangeOnlineConnected  = $true
        ExchangeEvidenceAvailable = $false
        ExchangeEvidencePartial   = $false
        ExchangeEvidenceSource    = 'ExchangeOnlineSupplemented'
        ExchangeEvidenceState     = 'NotCollected'
        CollectedAtUtc           = Get-AssessmentTimestampUtc
        CoverageState            = [string](Get-AssessmentObjectPropertyValue -Object $BaselineEvidence -Name 'CoverageState')
    }

    try {
        $result.PresetPolicies = @(Get-EOPProtectionPolicyRule -ErrorAction Stop)
        $result.PresetPoliciesCollected = $true
    }
    catch {
        $result.CollectionWarnings += "Preset security policy data unavailable: $($_.Exception.Message)"
    }

    try {
        $result.AtpPolicy = Get-AtpPolicyForO365 -ErrorAction Stop
        $result.AtpPolicyCollected = $true
    }
    catch {
        $result.CollectionWarnings += "ATP policy data unavailable: $($_.Exception.Message)"
    }

    try {
        $result.ZapPolicy = Get-HostedContentFilterPolicy -Identity Default -ErrorAction Stop
        $result.ZapCollected = $true
    }
    catch {
        $result.CollectionWarnings += "ZAP policy data unavailable: $($_.Exception.Message)"
    }

    $result.DefenderCollected = `
        $result.SecureScoreCollected -or
        $result.ControlProfilesCollected -or
        $result.PresetPoliciesCollected -or
        $result.AtpPolicyCollected -or
        $result.ZapCollected

    $result.ExchangeEvidenceAvailable = [bool](
        $result.PresetPoliciesCollected -or
        $result.AtpPolicyCollected -or
        $result.ZapCollected
    )
    $result.ExchangeEvidencePartial = [bool](-not (
            $result.PresetPoliciesCollected -and
            $result.AtpPolicyCollected -and
            $result.ZapCollected
        ))
    $result.ExchangeEvidenceState = if ($result.ExchangeEvidenceAvailable) {
        if ($result.ExchangeEvidencePartial -or @($result.CollectionWarnings).Count -gt 0) {
            'PartiallyCollected'
        }
        else {
            'Collected'
        }
    }
    else {
        'LicensedButInaccessible'
    }

    $result.CollectionWarnings = @(
        foreach ($warning in @(Get-AssessmentStringArray -Items $result.CollectionWarnings)) {
            $suppressWarning = $false
            if ($result.PresetPoliciesCollected -and [string]$warning -match '(?i)(preset security policy data unavailable|preset policy evidence was unavailable|exchange online module not connected.*preset security policy)') {
                $suppressWarning = $true
            }
            elseif ($result.AtpPolicyCollected -and [string]$warning -match '(?i)(ATP policy data unavailable|ATP policy evidence was unavailable)') {
                $suppressWarning = $true
            }
            elseif ($result.ZapCollected -and [string]$warning -match '(?i)(ZAP policy data unavailable|ZAP policy evidence was unavailable)') {
                $suppressWarning = $true
            }

            if (-not $suppressWarning) {
                [string]$warning
            }
        }
    ) | Sort-Object -Unique
    $result.CollectionWarningDetails = @(
        foreach ($detail in @(ConvertTo-AssessmentObjectArray -InputObject $result.CollectionWarningDetails)) {
            $context = [string](Get-AssessmentObjectPropertyValue -Object $detail -Name 'Context')
            $suppressDetail = $false
            if ($result.PresetPoliciesCollected -and $context -eq 'Get-TargetedDefenderEvidence.PresetPolicies') {
                $suppressDetail = $true
            }
            elseif ($result.AtpPolicyCollected -and $context -eq 'Get-TargetedDefenderEvidence.AtpPolicy') {
                $suppressDetail = $true
            }
            elseif ($result.ZapCollected -and $context -eq 'Get-TargetedDefenderEvidence.ZapPolicy') {
                $suppressDetail = $true
            }

            if (-not $suppressDetail) {
                $detail
            }
        }
    )
    $result.CollectionWarnings = @(Get-AssessmentStringArray -Items $result.CollectionWarnings)
    if ([string]::IsNullOrWhiteSpace([string]$result.CoverageState)) {
        $result.CoverageState = if ($result.DefenderCollected) {
            if (@($result.CollectionWarnings).Count -gt 0) { 'Partial' } else { 'Complete' }
        }
        else {
            'Unavailable'
        }
    }

    return [pscustomobject]$result
}

function Sync-AssessmentDefenderFallbackFindings {
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()][object[]]$Findings = @(),
        [bool]$ExchangeOnlineConnected = $false
    )

    $normalizedFindings = @(
        ConvertTo-AssessmentObjectArray -InputObject $Findings |
            Where-Object { $null -ne $_ }
    )
    if (-not $ExchangeOnlineConnected -or @($normalizedFindings).Count -eq 0) {
        return @($normalizedFindings)
    }

    $exchangeFallbackNote = 'Exchange Online was connected elsewhere in this run, but Defender supplemental Exchange evidence remained only partially available through the Graph fallback path.'
    foreach ($finding in @($normalizedFindings)) {
        $findingEvidence = Get-AssessmentObjectPropertyValue -Object $finding -Name 'Evidence'
        if ($null -eq $findingEvidence) {
            $findingEvidence = [pscustomobject]@{}
            $finding | Add-Member -NotePropertyName 'Evidence' -NotePropertyValue $findingEvidence -Force
        }

        $findingEvidence | Add-Member -NotePropertyName 'ExchangeOnlineConnected' -NotePropertyValue $true -Force
        $findingEvidence | Add-Member -NotePropertyName 'ExchangeOnlineConnectedFromContext' -NotePropertyValue $true -Force
        $findingEvidence | Add-Member -NotePropertyName 'ExchangeEvidencePartial' -NotePropertyValue $true -Force
        $findingEvidence | Add-Member -NotePropertyName 'ExchangeEvidenceSource' -NotePropertyValue 'ExchangeOnlineConnectedParentFallback' -Force
        $findingEvidence | Add-Member -NotePropertyName 'ExchangeEvidenceState' -NotePropertyValue 'PartiallyCollected' -Force
        $findingEvidence | Add-Member -NotePropertyName 'ExchangeEvidenceNote' -NotePropertyValue $exchangeFallbackNote -Force

        $updatedWarnings = @(
            @(
                Get-AssessmentStringArray -Items (Get-AssessmentObjectPropertyValue -Object $finding -Name 'CollectionWarnings')
            ) +
            @(
                Get-AssessmentStringArray -Items (Get-AssessmentObjectPropertyValue -Object $findingEvidence -Name 'CollectionWarnings')
            )
        ) | Where-Object {
            -not [string]::IsNullOrWhiteSpace([string]$_) -and
            [string]$_ -notmatch '(?i)Exchange Online module not connected'
        } | Sort-Object -Unique
        $updatedWarnings = @($updatedWarnings + $exchangeFallbackNote) | Sort-Object -Unique

        $findingEvidence | Add-Member -NotePropertyName 'CollectionWarnings' -NotePropertyValue @($updatedWarnings) -Force
        $finding | Add-Member -NotePropertyName 'CollectionWarnings' -NotePropertyValue @($updatedWarnings) -Force
    }

    return @($normalizedFindings)
}

function Invoke-AssessmentGraphChild {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Payload
    )

    $started = [datetime]::UtcNow
    $result = New-AssessmentChildResultSkeleton -Workload 'Graph'
    $runFailures = New-Object System.Collections.ArrayList
    $coverageFailures = New-Object System.Collections.ArrayList

    try {
        Import-AssessmentProjectModules `
            -CoreModulePath ([string](Get-AssessmentObjectPropertyValue -Object (Get-AssessmentObjectPropertyValue -Object $Payload -Name 'ProjectPaths') -Name 'CoreModule')) `
            -ContextModulePath ([string](Get-AssessmentObjectPropertyValue -Object (Get-AssessmentObjectPropertyValue -Object $Payload -Name 'ProjectPaths') -Name 'ContextModule')) `
            -CollectorModulePath ([string](Get-AssessmentObjectPropertyValue -Object (Get-AssessmentObjectPropertyValue -Object $Payload -Name 'ProjectPaths') -Name 'CollectorModule'))
        $graphModule = Import-AssessmentSelectedModule -SelectedPath ([string](Get-AssessmentObjectPropertyValue -Object (Get-AssessmentObjectPropertyValue -Object $Payload -Name 'SelectedModulePaths') -Name 'Graph'))

        $graphStatus = New-ConnectionStatusRecord -Workload 'Graph' -ModuleName 'Microsoft.Graph.Authentication' -AuthMode 'BrowserInteractive' -Required $true -Target ([string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'TenantId'))
        $defenderStatus = New-ConnectionStatusRecord -Workload 'Defender' -ModuleName 'Graph+ExchangeOnline' -AuthMode 'Derived' -Required ([bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $Payload -Name 'DefenderEnabled') -Default $false)) -Target ([string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'TenantId'))
        $graphStatus.ModuleVersion = if ($graphModule) { [string]$graphModule.Version } else { '' }
        $mandatoryScopes = @(Get-AssessmentStringArray -Items (Get-AssessmentObjectPropertyValue -Object $Payload -Name 'MandatoryScopes'))
        $optionalScopes = @(Get-AssessmentStringArray -Items (Get-AssessmentObjectPropertyValue -Object $Payload -Name 'OptionalScopes'))
        $requestedScopes = @(
            @($mandatoryScopes) +
            @($optionalScopes)
        ) | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } | Sort-Object -Unique
        $grantedOptionalScopes = @()
        $graphAuthWarnings = New-Object System.Collections.ArrayList

        $graphStatus.Attempted = $true
        try {
            Connect-MgGraph `
                -TenantId ([string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'TenantId')) `
                -ClientId ([string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'ClientId')) `
                -Scopes @($requestedScopes) `
                -ContextScope Process `
                -NoWelcome | Out-Null
        }
        catch {
            $graphConnectMessage = [string]$_.Exception.Message
            $optionalScopeFallbackAllowed = (
                @($optionalScopes).Count -gt 0 -and
                $graphConnectMessage -match '(?i)forbidden|unauthorized|insufficient privileges|consent|admin approval|badrequest|status code[:\s]+(400|401|403)'
            )

            if (-not $optionalScopeFallbackAllowed) {
                throw
            }

            [void]$graphAuthWarnings.Add("Graph optional scopes were not fully granted. Retrying with the mandatory read-only scope set. Original error: $graphConnectMessage")
            Connect-MgGraph `
                -TenantId ([string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'TenantId')) `
                -ClientId ([string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'ClientId')) `
                -Scopes @($mandatoryScopes) `
                -ContextScope Process `
                -NoWelcome | Out-Null
        }

        $graphContext = Get-MgContext -ErrorAction Stop
        $grantedScopes = @(Get-AssessmentStringArray -Items $graphContext.Scopes)
        $grantedOptionalScopes = @(
            foreach ($scope in @($optionalScopes)) {
                if ($grantedScopes -contains $scope) {
                    $scope
                }
            }
        )
        $effectiveScopes = @(
            @($mandatoryScopes) +
            @($grantedOptionalScopes)
        ) | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } | Sort-Object -Unique
        $graphStatus.Connected = $true
        $graphStatus.Target = [string]$graphContext.TenantId
        $graphStatus.TimestampUtc = Get-AssessmentTimestampUtc
        $graphStatus.Scopes = @($effectiveScopes)
        $tenantMetadata = Get-AssessmentTenantMetadataDetails -GraphContext $graphContext
        $tenantObject = Get-AssessmentObjectPropertyValue -Object $tenantMetadata -Name 'TenantObject'
        $tenantName = [string](Get-AssessmentObjectPropertyValue -Object $tenantObject -Name 'displayName')
        $primaryDomain = [string](Get-AssessmentObjectPropertyValue -Object $tenantMetadata -Name 'PrimaryDomain')
        $initialDomain = [string](Get-AssessmentObjectPropertyValue -Object $tenantMetadata -Name 'InitialDomain')

        $sharePointAdminResolution = if (-not [string]::IsNullOrWhiteSpace([string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'SharePointAdminUrl'))) {
            [pscustomobject]@{
                ResolvedUrl      = ([string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'SharePointAdminUrl')).Trim()
                CandidateUrls    = @((([string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'SharePointAdminUrl')).Trim()))
                ResolutionSource = 'ExplicitParameter'
                IsGuessed        = $false
            }
        }
        else {
            Get-SharePointAdminUrl -TenantPrimaryDomain $primaryDomain -TenantDisplayName $tenantName -TenantInitialDomain $initialDomain
        }

        $contextConnectionResults = [ordered]@{
            Graph = $graphStatus
            ExchangeOnline = New-ConnectionStatusRecord -Workload 'Exchange Online' -ModuleName 'ExchangeOnlineManagement' -AuthMode 'BrowserInteractiveNoWAM' -Required ([bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $Payload -Name 'ExchangeEnabled') -Default $false)) -Target $primaryDomain
            SharePointOnline = New-ConnectionStatusRecord -Workload 'SharePoint Online' -ModuleName 'Microsoft.Online.SharePoint.PowerShell' -AuthMode 'BrowserOrderedAttempts' -Required ([bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $Payload -Name 'SharePointEnabled') -Default $false)) -Target ([string](Get-AssessmentObjectPropertyValue -Object $sharePointAdminResolution -Name 'ResolvedUrl'))
            MicrosoftTeams = New-ConnectionStatusRecord -Workload 'Microsoft Teams' -ModuleName 'MicrosoftTeams' -AuthMode 'BrowserInteractive' -Required ([bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $Payload -Name 'TeamsEnabled') -Default $false)) -Target ([string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'TenantId'))
            Teams = New-ConnectionStatusRecord -Workload 'Teams' -ModuleName 'MicrosoftTeams' -AuthMode 'BrowserInteractive' -Required ([bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $Payload -Name 'TeamsEnabled') -Default $false)) -Target ([string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'TenantId'))
            Defender = $defenderStatus
        }

        $context = Invoke-CompatibleAssessmentCommand -Name 'New-AssessmentContext' -Parameters @{
            TenantId            = [string](Get-AssessmentObjectPropertyValue -Object $tenantObject -Name 'id')
            TenantName          = $tenantName
            TenantPrimaryDomain = $primaryDomain
            GraphContext        = [pscustomobject]@{
                TenantId     = [string]$graphContext.TenantId
                ClientId     = [string]$graphContext.ClientId
                AppName      = [string]$graphContext.AppName
                Environment  = [string]$graphContext.Environment
                ContextScope = [string]$graphContext.ContextScope
                Scopes       = @($effectiveScopes)
            }
            OutputPath          = [string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'OutputPath')
            RawOutputPath       = [string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'RawOutputPath')
            HtmlOutputPath      = [string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'HtmlOutputPath')
            RemediationMap      = ConvertTo-AssessmentHashtable -InputObject (Get-AssessmentObjectPropertyValue -Object $Payload -Name 'RemediationMap')
            ConnectedModules    = [ordered]@{
                Graph            = $true
                ExchangeOnline   = $false
                SharePointOnline = $false
                MicrosoftTeams   = $false
                Teams            = $false
            }
            ConnectionResults   = $contextConnectionResults
            ExecutionMode       = [string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'ExecutionMode')
            ScoringMode         = [string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'ExecutionMode')
            DeliverablePolicy   = Get-AssessmentDeliverablePolicy -Mode ([string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'ExecutionMode'))
            EvidencePolicy      = Get-AssessmentEvidencePolicy -Mode ([string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'ExecutionMode'))
        }
        $context | Add-Member -NotePropertyName 'TenantInitialDomain' -NotePropertyValue $initialDomain -Force
        $sharedGraphEvidence = Get-SharedGraphEvidence -Context $context
        $context.Cache['SharedGraphEvidence'] = $sharedGraphEvidence

        $graphDefenderEvidence = $null
        $fallbackDefenderFindings = @()
        if ([bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $Payload -Name 'DefenderEnabled') -Default $false) -and -not [string]::IsNullOrWhiteSpace([string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'DefenderEnginePath'))) {
            $graphDefenderEvidence = Get-TargetedDefenderEvidence -Context $context
            $fallbackDefenderFindings = Invoke-AssessmentChildEngine `
                -Engine @{
                    Name             = 'Defender for Office 365'
                    Command          = 'Invoke-DefenderCheck'
                    Path             = [string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'DefenderEnginePath')
                    ErrorId          = 'DEF-ERROR'
                    Source           = 'Defender'
                    Category         = 'Threat Protection'
                    ZeroTrustPillar  = 'Network'
                    ModuleName       = 'Microsoft.Graph.Authentication'
                } `
                -Context $context `
                -RunFailures $runFailures `
                -CoverageFailures $coverageFailures
        }

        $result.ConnectionResults = [ordered]@{
            Graph    = $graphStatus
            Defender = $defenderStatus
        }
        $result.Metadata = [pscustomobject]@{
            TenantMetadata            = [pscustomobject]@{
                TenantId      = [string](Get-AssessmentObjectPropertyValue -Object $tenantObject -Name 'id')
                TenantName    = $tenantName
                PrimaryDomain = $primaryDomain
                InitialDomain = $initialDomain
            }
            SharePointAdminResolution = $sharePointAdminResolution
            ContextTemplate           = $context
            SharedGraphEvidence       = $sharedGraphEvidence
            GraphDefenderEvidenceBase = $graphDefenderEvidence
            DefenderFallbackFindings  = @($fallbackDefenderFindings)
            PermissionMap             = @(ConvertTo-AssessmentObjectArray -InputObject (Get-AssessmentObjectPropertyValue -Object $Payload -Name 'PermissionMap'))
            MandatoryScopesRequested  = @($mandatoryScopes)
            OptionalScopesRequested   = @($optionalScopes)
            OptionalScopesGranted     = @($grantedOptionalScopes)
        }
        $result.Findings = @($fallbackDefenderFindings)
        $result.RunWarnings = @(Get-AssessmentStringArray -Items $graphAuthWarnings)
    }
    catch {
        $graphFailure = New-AssessmentFailureRecord `
            -FailureType 'ConnectionFailure' `
            -Stage 'GraphConnect' `
            -Workload 'Graph' `
            -ModuleName 'Microsoft.Graph.Authentication' `
            -EngineName 'Graph' `
            -Message $_.Exception.Message `
            -ErrorRecord $_
        [void]$runFailures.Add($graphFailure)
        [void]$coverageFailures.Add($graphFailure)

        $graphFailureFindings = @()
        if ([bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $Payload -Name 'DefenderEnabled') -Default $false)) {
            $graphFailureFindings += New-AssessmentCoverageFinding `
                -Id 'DEF-ERROR' `
                -Title 'Defender for Office 365 engine coverage failure' `
                -WhyItMatters 'Microsoft Graph connectivity failed, so Defender for Office 365 evidence could not be collected in this run.' `
                -Category 'Threat Protection' `
                -Source 'Defender' `
                -ZeroTrustPillar 'Network' `
                -FailureType 'ConnectionFailure' `
                -Stage 'GraphConnect' `
                -ErrorText $_.Exception.Message
        }
        $result.Findings = @($graphFailureFindings)

        $result.RunErrors = @("Graph child workload failed: $($_.Exception.Message)")
    }
    finally {
        $result.RunFailures = @($runFailures)
        $result.CoverageFailures = @($coverageFailures)
        $result.ChildSucceeded = (@($runFailures).Count -eq 0 -and @($result.RunErrors).Count -eq 0)
        $completed = [datetime]::UtcNow
        $result.Timings.CompletedAtUtc = $completed.ToString('o')
        $result.Timings.DurationMs = [int][Math]::Round(($completed - $started).TotalMilliseconds, 0)
        try {
            Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null
        }
        catch {
        }
    }

    return $result
}

function Invoke-AssessmentExchangeChild {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Payload
    )

    $started = [datetime]::UtcNow
    $result = New-AssessmentChildResultSkeleton -Workload 'ExchangeOnline'
    $runFailures = New-Object System.Collections.ArrayList
    $coverageFailures = New-Object System.Collections.ArrayList

    try {
        Import-AssessmentProjectModules `
            -CoreModulePath ([string](Get-AssessmentObjectPropertyValue -Object (Get-AssessmentObjectPropertyValue -Object $Payload -Name 'ProjectPaths') -Name 'CoreModule')) `
            -ContextModulePath ([string](Get-AssessmentObjectPropertyValue -Object (Get-AssessmentObjectPropertyValue -Object $Payload -Name 'ProjectPaths') -Name 'ContextModule')) `
            -CollectorModulePath ([string](Get-AssessmentObjectPropertyValue -Object (Get-AssessmentObjectPropertyValue -Object $Payload -Name 'ProjectPaths') -Name 'CollectorModule'))
        $exoModule = Import-AssessmentSelectedModule -SelectedPath ([string](Get-AssessmentObjectPropertyValue -Object (Get-AssessmentObjectPropertyValue -Object $Payload -Name 'SelectedModulePaths') -Name 'ExchangeOnline'))

        $graphConnected = [bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $Payload -Name 'GraphConnected') -Default $false)
        $organizationTarget = [string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'Organization')
        if ([string]::IsNullOrWhiteSpace($organizationTarget)) {
            throw 'Exchange Online organization target could not be resolved from Graph tenant metadata.'
        }

        $connectionResults = [ordered]@{
            Graph = New-ConnectionStatusRecord -Workload 'Graph' -ModuleName 'Microsoft.Graph.Authentication' -AuthMode 'BrowserInteractive' -Required $true -Target ([string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'TenantId'))
            ExchangeOnline = New-ConnectionStatusRecord -Workload 'Exchange Online' -ModuleName 'ExchangeOnlineManagement' -AuthMode 'BrowserInteractiveNoWAM' -Required $true -Target $organizationTarget
            SharePointOnline = New-ConnectionStatusRecord -Workload 'SharePoint Online' -ModuleName 'Microsoft.Online.SharePoint.PowerShell' -AuthMode 'BrowserOrderedAttempts' -Required $false -Target ''
            MicrosoftTeams = New-ConnectionStatusRecord -Workload 'Microsoft Teams' -ModuleName 'MicrosoftTeams' -AuthMode 'BrowserInteractive' -Required $false -Target ([string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'TenantId'))
            Teams = New-ConnectionStatusRecord -Workload 'Teams' -ModuleName 'MicrosoftTeams' -AuthMode 'BrowserInteractive' -Required $false -Target ([string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'TenantId'))
            Defender = New-ConnectionStatusRecord -Workload 'Defender' -ModuleName 'Graph+ExchangeOnline' -AuthMode 'Derived' -Required ([bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $Payload -Name 'DefenderEnabled') -Default $false)) -Target ([string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'TenantId'))
        }
        $connectionResults.Graph.Connected = $graphConnected
        $connectionResults.Graph.Attempted = $graphConnected
        $connectionResults.Graph.TimestampUtc = Get-AssessmentTimestampUtc

        $connectionResults.ExchangeOnline.Attempted = $true
        $connectionResults.ExchangeOnline.ModuleVersion = if ($exoModule) { [string]$exoModule.Version } else { '' }
        $exoConnectCommand = Get-Command -Name 'Connect-ExchangeOnline' -ErrorAction Stop
        $exoAttemptDefinitions = @(
            [pscustomobject]@{
                Name       = 'BrowserInteractiveNoWAM'
                AuthMode   = 'BrowserInteractiveNoWAM'
                Supported  = [bool]($exoConnectCommand.Parameters.ContainsKey('Organization') -and $exoConnectCommand.Parameters.ContainsKey('DisableWAM'))
                Parameters = [ordered]@{
                    Organization = $organizationTarget
                    ShowBanner   = $false
                    DisableWAM   = $true
                    ErrorAction  = 'Stop'
                }
            }
        )
        Invoke-AssessmentConnectionAttemptSet `
            -ConnectionStatus $connectionResults.ExchangeOnline `
            -AttemptDefinitions $exoAttemptDefinitions `
            -ConnectAction {
                param($Parameters)
                Connect-ExchangeOnline @Parameters | Out-Null
            } `
            -FailureMessage 'All Exchange Online browser authentication attempts failed.' | Out-Null
        $connectionResults.ExchangeOnline.Connected = $true
        $connectionResults.ExchangeOnline.TimestampUtc = Get-AssessmentTimestampUtc

        $connectionResults.Defender.Attempted = [bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $Payload -Name 'DefenderEnabled') -Default $false)
        $connectionResults.Defender.Connected = $graphConnected
        $connectionResults.Defender.TimestampUtc = Get-AssessmentTimestampUtc
        if (-not $graphConnected) {
            $connectionResults.Defender.FailureMessage = 'Defender assessment requires Graph connectivity.'
        }
        elseif (-not $connectionResults.ExchangeOnline.Connected) {
            $connectionResults.Defender.FailureMessage = 'Defender assessment can run with Graph only, but Exchange Online evidence will be partial or unavailable.'
        }

        $context = New-NormalizedAssessmentContext `
            -Template (Get-AssessmentObjectPropertyValue -Object $Payload -Name 'ContextTemplate') `
            -TenantId ([string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'TenantId')) `
            -TenantName ([string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'TenantName')) `
            -PrimaryDomain ([string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'PrimaryDomain')) `
            -InitialDomain ([string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'InitialDomain')) `
            -OutputPath ([string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'OutputPath')) `
            -RawOutputPath ([string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'RawOutputPath')) `
            -HtmlOutputPath ([string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'HtmlOutputPath')) `
            -RemediationMap (ConvertTo-AssessmentHashtable -InputObject (Get-AssessmentObjectPropertyValue -Object $Payload -Name 'RemediationMap')) `
            -ConnectionResults $connectionResults `
            -ExecutionMode ([string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'ExecutionMode'))
        $sharedGraphEvidence = Get-AssessmentObjectPropertyValue -Object $Payload -Name 'SharedGraphEvidence'
        if ($null -ne $sharedGraphEvidence) {
            $context.Cache['SharedGraphEvidence'] = $sharedGraphEvidence
        }

        $exoFindings = Invoke-AssessmentChildEngine `
            -Engine @{
                Name            = 'Exchange Online'
                Command         = 'Invoke-EXOCheck'
                Path            = [string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'EXOEnginePath')
                ErrorId         = 'EXO-ERROR'
                Source          = 'EXO'
                Category        = 'Email Security'
                ZeroTrustPillar = 'Network'
                ModuleName      = 'ExchangeOnlineManagement'
            } `
            -Context $context `
            -RunFailures $runFailures `
            -CoverageFailures $coverageFailures

        $defenderFindings = @()
        if ([bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $Payload -Name 'DefenderEnabled') -Default $false) -and -not [string]::IsNullOrWhiteSpace([string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'DefenderEnginePath'))) {
            $script:AssessmentInjectedDefenderEvidence = Get-DefenderEvidenceWithEXOSupplement -BaselineEvidence (Get-AssessmentObjectPropertyValue -Object $Payload -Name 'GraphDefenderEvidenceBase')
            function Get-TargetedDefenderEvidence {
                [CmdletBinding()]
                param(
                    [Parameter(Mandatory)][object]$Context
                )

                return $script:AssessmentInjectedDefenderEvidence
            }

            $defenderFindings = Invoke-AssessmentChildEngine `
                -Engine @{
                    Name            = 'Defender for Office 365'
                    Command         = 'Invoke-DefenderCheck'
                    Path            = [string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'DefenderEnginePath')
                    ErrorId         = 'DEF-ERROR'
                    Source          = 'Defender'
                    Category        = 'Threat Protection'
                    ZeroTrustPillar = 'Network'
                    ModuleName      = 'ExchangeOnlineManagement'
                } `
                -Context $context `
                -RunFailures $runFailures `
                -CoverageFailures $coverageFailures
        }

        $result.ConnectionResults = $connectionResults
        $result.Findings = @($exoFindings) + @($defenderFindings)
        $result.Metadata = [pscustomobject]@{
            DefenderFindingsAvailable = [bool](@($defenderFindings).Count -gt 0)
        }
    }
    catch {
        $exoFailure = New-AssessmentFailureRecord `
            -FailureType 'ConnectionFailure' `
            -Stage 'WorkloadConnect' `
            -Workload 'Exchange Online' `
            -ModuleName 'ExchangeOnlineManagement' `
            -EngineName 'Exchange Online' `
            -Source 'EXO' `
            -Message $_.Exception.Message `
            -ErrorRecord $_
        [void]$runFailures.Add($exoFailure)
        [void]$coverageFailures.Add($exoFailure)
        $result.RunErrors = @("Exchange Online child workload failed: $($_.Exception.Message)")
    }
    finally {
        $result.RunFailures = @($runFailures)
        $result.CoverageFailures = @($coverageFailures)
        $result.ChildSucceeded = (@($runFailures).Count -eq 0 -and @($result.RunErrors).Count -eq 0)
        $completed = [datetime]::UtcNow
        $result.Timings.CompletedAtUtc = $completed.ToString('o')
        $result.Timings.DurationMs = [int][Math]::Round(($completed - $started).TotalMilliseconds, 0)
        try {
            Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
        }
        catch {
        }
    }

    return $result
}

function Invoke-AssessmentSharePointChild {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Payload
    )

    $started = [datetime]::UtcNow
    $result = New-AssessmentChildResultSkeleton -Workload 'SharePointOnline'
    $runFailures = New-Object System.Collections.ArrayList
    $coverageFailures = New-Object System.Collections.ArrayList

    try {
        Import-AssessmentProjectModules `
            -CoreModulePath ([string](Get-AssessmentObjectPropertyValue -Object (Get-AssessmentObjectPropertyValue -Object $Payload -Name 'ProjectPaths') -Name 'CoreModule')) `
            -ContextModulePath ([string](Get-AssessmentObjectPropertyValue -Object (Get-AssessmentObjectPropertyValue -Object $Payload -Name 'ProjectPaths') -Name 'ContextModule')) `
            -CollectorModulePath ([string](Get-AssessmentObjectPropertyValue -Object (Get-AssessmentObjectPropertyValue -Object $Payload -Name 'ProjectPaths') -Name 'CollectorModule'))
        $spoModule = Import-AssessmentSelectedModule -SelectedPath ([string](Get-AssessmentObjectPropertyValue -Object (Get-AssessmentObjectPropertyValue -Object $Payload -Name 'SelectedModulePaths') -Name 'SharePointOnline'))

        $resolvedAdminUrl = [string](Get-AssessmentObjectPropertyValue -Object (Get-AssessmentObjectPropertyValue -Object $Payload -Name 'SharePointAdminResolution') -Name 'ResolvedUrl')
        if ([string]::IsNullOrWhiteSpace($resolvedAdminUrl)) {
            throw 'No SharePoint admin URL was resolved for SharePoint Online connection.'
        }

        $connectionResults = [ordered]@{
            Graph = New-ConnectionStatusRecord -Workload 'Graph' -ModuleName 'Microsoft.Graph.Authentication' -AuthMode 'BrowserInteractive' -Required $true -Target ([string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'TenantId'))
            ExchangeOnline = New-ConnectionStatusRecord -Workload 'Exchange Online' -ModuleName 'ExchangeOnlineManagement' -AuthMode 'BrowserInteractiveNoWAM' -Required $false -Target ''
            SharePointOnline = New-ConnectionStatusRecord -Workload 'SharePoint Online' -ModuleName 'Microsoft.Online.SharePoint.PowerShell' -AuthMode 'BrowserOrderedAttempts' -Required $true -Target $resolvedAdminUrl
            MicrosoftTeams = New-ConnectionStatusRecord -Workload 'Microsoft Teams' -ModuleName 'MicrosoftTeams' -AuthMode 'BrowserInteractive' -Required $false -Target ([string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'TenantId'))
            Teams = New-ConnectionStatusRecord -Workload 'Teams' -ModuleName 'MicrosoftTeams' -AuthMode 'BrowserInteractive' -Required $false -Target ([string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'TenantId'))
            Defender = New-ConnectionStatusRecord -Workload 'Defender' -ModuleName 'Graph+ExchangeOnline' -AuthMode 'Derived' -Required $false -Target ([string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'TenantId'))
        }
        $connectionResults.Graph.Connected = [bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $Payload -Name 'GraphConnected') -Default $false)
        $connectionResults.Graph.Attempted = $connectionResults.Graph.Connected
        $connectionResults.SharePointOnline.Attempted = $true
        $connectionResults.SharePointOnline.ModuleVersion = if ($spoModule) { [string]$spoModule.Version } else { '' }
        $connectionResults.SharePointOnline.ResolutionSource = [string](Get-AssessmentObjectPropertyValue -Object (Get-AssessmentObjectPropertyValue -Object $Payload -Name 'SharePointAdminResolution') -Name 'ResolutionSource')
        $connectionResults.SharePointOnline.IsGuessed = [bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object (Get-AssessmentObjectPropertyValue -Object $Payload -Name 'SharePointAdminResolution') -Name 'IsGuessed') -Default $false)
        $connectionResults.SharePointOnline.CandidateTargets = @(Get-AssessmentStringArray -Items (Get-AssessmentObjectPropertyValue -Object (Get-AssessmentObjectPropertyValue -Object $Payload -Name 'SharePointAdminResolution') -Name 'CandidateUrls'))

        $spoConnectCommand = Get-Command -Name 'Connect-SPOService' -ErrorAction Stop
        $spoAuthenticationUrl = 'https://login.microsoftonline.com/organizations'
        $spoAttemptDefinitions = @(
            [pscustomobject]@{
                Name       = 'UseSystemBrowser'
                AuthMode   = 'SystemBrowser'
                Supported  = [bool]$spoConnectCommand.Parameters.ContainsKey('UseSystemBrowser')
                Parameters = [ordered]@{ Url = $resolvedAdminUrl; UseSystemBrowser = $true; ErrorAction = 'Stop' }
            },
            [pscustomobject]@{
                Name       = 'ModernAuthWithAuthenticationUrl'
                AuthMode   = 'ModernAuthWithAuthenticationUrl'
                Supported  = [bool]($spoConnectCommand.Parameters.ContainsKey('ModernAuth') -and $spoConnectCommand.Parameters.ContainsKey('AuthenticationUrl'))
                Parameters = [ordered]@{ Url = $resolvedAdminUrl; ModernAuth = $true; AuthenticationUrl = $spoAuthenticationUrl; ErrorAction = 'Stop' }
            }
        )

        Invoke-AssessmentConnectionAttemptSet `
            -ConnectionStatus $connectionResults.SharePointOnline `
            -AttemptDefinitions $spoAttemptDefinitions `
            -ConnectAction {
                param($Parameters)
                Connect-SPOService @Parameters | Out-Null
            } `
            -FailureMessage 'All SharePoint Online browser authentication attempts failed.' | Out-Null
        $connectionResults.SharePointOnline.Connected = $true
        $connectionResults.SharePointOnline.TimestampUtc = Get-AssessmentTimestampUtc

        $context = New-NormalizedAssessmentContext `
            -Template (Get-AssessmentObjectPropertyValue -Object $Payload -Name 'ContextTemplate') `
            -TenantId ([string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'TenantId')) `
            -TenantName ([string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'TenantName')) `
            -PrimaryDomain ([string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'PrimaryDomain')) `
            -InitialDomain ([string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'InitialDomain')) `
            -OutputPath ([string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'OutputPath')) `
            -RawOutputPath ([string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'RawOutputPath')) `
            -HtmlOutputPath ([string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'HtmlOutputPath')) `
            -RemediationMap (ConvertTo-AssessmentHashtable -InputObject (Get-AssessmentObjectPropertyValue -Object $Payload -Name 'RemediationMap')) `
            -ConnectionResults $connectionResults `
            -ExecutionMode ([string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'ExecutionMode'))
        $sharedGraphEvidence = Get-AssessmentObjectPropertyValue -Object $Payload -Name 'SharedGraphEvidence'
        if ($null -ne $sharedGraphEvidence) {
            $context.Cache['SharedGraphEvidence'] = $sharedGraphEvidence
        }

        $spoFindings = Invoke-AssessmentChildEngine `
            -Engine @{
                Name            = 'SharePoint Online'
                Command         = 'Invoke-SPOCheck'
                Path            = [string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'SPOEnginePath')
                ErrorId         = 'SPO-ERROR'
                Source          = 'SPO'
                Category        = 'Data Protection'
                ZeroTrustPillar = 'Data'
                ModuleName      = 'Microsoft.Online.SharePoint.PowerShell'
            } `
            -Context $context `
            -RunFailures $runFailures `
            -CoverageFailures $coverageFailures

        $result.ConnectionResults = $connectionResults
        $result.Findings = @($spoFindings)
    }
    catch {
        $spoFailure = New-AssessmentFailureRecord `
            -FailureType 'ConnectionFailure' `
            -Stage 'WorkloadConnect' `
            -Workload 'SharePoint Online' `
            -ModuleName 'Microsoft.Online.SharePoint.PowerShell' `
            -EngineName 'SharePoint Online' `
            -Source 'SPO' `
            -Message $_.Exception.Message `
            -ErrorRecord $_
        [void]$runFailures.Add($spoFailure)
        [void]$coverageFailures.Add($spoFailure)
        $result.RunErrors = @("SharePoint Online child workload failed: $($_.Exception.Message)")
    }
    finally {
        $result.RunFailures = @($runFailures)
        $result.CoverageFailures = @($coverageFailures)
        $result.ChildSucceeded = (@($runFailures).Count -eq 0 -and @($result.RunErrors).Count -eq 0)
        $completed = [datetime]::UtcNow
        $result.Timings.CompletedAtUtc = $completed.ToString('o')
        $result.Timings.DurationMs = [int][Math]::Round(($completed - $started).TotalMilliseconds, 0)
        try {
            Disconnect-SPOService -ErrorAction SilentlyContinue | Out-Null
        }
        catch {
        }
    }

    return $result
}

function Invoke-AssessmentTeamsChild {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Payload
    )

    $started = [datetime]::UtcNow
    $result = New-AssessmentChildResultSkeleton -Workload 'Teams'
    $runFailures = New-Object System.Collections.ArrayList
    $coverageFailures = New-Object System.Collections.ArrayList

    try {
        Import-AssessmentProjectModules `
            -CoreModulePath ([string](Get-AssessmentObjectPropertyValue -Object (Get-AssessmentObjectPropertyValue -Object $Payload -Name 'ProjectPaths') -Name 'CoreModule')) `
            -ContextModulePath ([string](Get-AssessmentObjectPropertyValue -Object (Get-AssessmentObjectPropertyValue -Object $Payload -Name 'ProjectPaths') -Name 'ContextModule')) `
            -CollectorModulePath ([string](Get-AssessmentObjectPropertyValue -Object (Get-AssessmentObjectPropertyValue -Object $Payload -Name 'ProjectPaths') -Name 'CollectorModule'))
        $teamsModule = Import-AssessmentSelectedModule -SelectedPath ([string](Get-AssessmentObjectPropertyValue -Object (Get-AssessmentObjectPropertyValue -Object $Payload -Name 'SelectedModulePaths') -Name 'MicrosoftTeams'))

        $connectionResults = [ordered]@{
            Graph = New-ConnectionStatusRecord -Workload 'Graph' -ModuleName 'Microsoft.Graph.Authentication' -AuthMode 'BrowserInteractive' -Required $true -Target ([string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'TenantId'))
            ExchangeOnline = New-ConnectionStatusRecord -Workload 'Exchange Online' -ModuleName 'ExchangeOnlineManagement' -AuthMode 'BrowserInteractiveNoWAM' -Required $false -Target ''
            SharePointOnline = New-ConnectionStatusRecord -Workload 'SharePoint Online' -ModuleName 'Microsoft.Online.SharePoint.PowerShell' -AuthMode 'BrowserOrderedAttempts' -Required $false -Target ''
            MicrosoftTeams = New-ConnectionStatusRecord -Workload 'Microsoft Teams' -ModuleName 'MicrosoftTeams' -AuthMode 'BrowserInteractive' -Required $true -Target ([string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'TenantId'))
            Teams = New-ConnectionStatusRecord -Workload 'Teams' -ModuleName 'MicrosoftTeams' -AuthMode 'BrowserInteractive' -Required $true -Target ([string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'TenantId'))
            Defender = New-ConnectionStatusRecord -Workload 'Defender' -ModuleName 'Graph+ExchangeOnline' -AuthMode 'Derived' -Required $false -Target ([string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'TenantId'))
        }
        $connectionResults.Graph.Connected = [bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $Payload -Name 'GraphConnected') -Default $false)
        $connectionResults.Graph.Attempted = $connectionResults.Graph.Connected
        $connectionResults.MicrosoftTeams.Attempted = $true
        $connectionResults.MicrosoftTeams.ModuleVersion = if ($teamsModule) { [string]$teamsModule.Version } else { '' }
        $teamsConnectCommand = Get-Command -Name 'Connect-MicrosoftTeams' -ErrorAction Stop
        $teamsAttemptDefinitions = @(
            [pscustomobject]@{
                Name       = 'BrowserInteractive'
                AuthMode   = 'BrowserInteractive'
                Supported  = [bool]$teamsConnectCommand.Parameters.ContainsKey('TenantId')
                Parameters = [ordered]@{
                    TenantId    = [string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'TenantId')
                    ErrorAction = 'Stop'
                }
            }
        )
        Invoke-AssessmentConnectionAttemptSet `
            -ConnectionStatus $connectionResults.MicrosoftTeams `
            -AttemptDefinitions $teamsAttemptDefinitions `
            -ConnectAction {
                param($Parameters)
                Connect-MicrosoftTeams @Parameters | Out-Null
            } `
            -FailureMessage 'All Microsoft Teams browser authentication attempts failed.' | Out-Null
        $connectionResults.MicrosoftTeams.Connected = $true
        $connectionResults.MicrosoftTeams.TimestampUtc = Get-AssessmentTimestampUtc
        $connectionResults.Teams = Normalize-ConnectionStatusRecord -Record $connectionResults.MicrosoftTeams -Fallback $connectionResults.Teams

        $context = New-NormalizedAssessmentContext `
            -Template (Get-AssessmentObjectPropertyValue -Object $Payload -Name 'ContextTemplate') `
            -TenantId ([string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'TenantId')) `
            -TenantName ([string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'TenantName')) `
            -PrimaryDomain ([string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'PrimaryDomain')) `
            -InitialDomain ([string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'InitialDomain')) `
            -OutputPath ([string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'OutputPath')) `
            -RawOutputPath ([string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'RawOutputPath')) `
            -HtmlOutputPath ([string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'HtmlOutputPath')) `
            -RemediationMap (ConvertTo-AssessmentHashtable -InputObject (Get-AssessmentObjectPropertyValue -Object $Payload -Name 'RemediationMap')) `
            -ConnectionResults $connectionResults `
            -ExecutionMode ([string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'ExecutionMode'))
        $sharedGraphEvidence = Get-AssessmentObjectPropertyValue -Object $Payload -Name 'SharedGraphEvidence'
        if ($null -ne $sharedGraphEvidence) {
            $context.Cache['SharedGraphEvidence'] = $sharedGraphEvidence
        }

        $teamsFindings = Invoke-AssessmentChildEngine `
            -Engine @{
                Name            = 'Teams'
                Command         = 'Invoke-TeamsCheck'
                Path            = [string](Get-AssessmentObjectPropertyValue -Object $Payload -Name 'TeamsEnginePath')
                ErrorId         = 'TEAMS-ERROR'
                Source          = 'Teams'
                Category        = 'Collaboration Security'
                ZeroTrustPillar = 'Applications'
                ModuleName      = 'MicrosoftTeams'
            } `
            -Context $context `
            -RunFailures $runFailures `
            -CoverageFailures $coverageFailures

        $result.ConnectionResults = $connectionResults
        $result.Findings = @($teamsFindings)
    }
    catch {
        $teamsFailure = New-AssessmentFailureRecord `
            -FailureType 'ConnectionFailure' `
            -Stage 'WorkloadConnect' `
            -Workload 'Microsoft Teams' `
            -ModuleName 'MicrosoftTeams' `
            -EngineName 'Teams' `
            -Source 'Teams' `
            -Message $_.Exception.Message `
            -ErrorRecord $_
        [void]$runFailures.Add($teamsFailure)
        [void]$coverageFailures.Add($teamsFailure)
        $result.RunErrors = @("Teams child workload failed: $($_.Exception.Message)")
    }
    finally {
        $result.RunFailures = @($runFailures)
        $result.CoverageFailures = @($coverageFailures)
        $result.ChildSucceeded = (@($runFailures).Count -eq 0 -and @($result.RunErrors).Count -eq 0)
        $completed = [datetime]::UtcNow
        $result.Timings.CompletedAtUtc = $completed.ToString('o')
        $result.Timings.DurationMs = [int][Math]::Round(($completed - $started).TotalMilliseconds, 0)
        try {
            Disconnect-MicrosoftTeams -ErrorAction SilentlyContinue | Out-Null
        }
        catch {
        }
    }

    return $result
}

function Invoke-AssessmentChildMode {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Workload,
        [Parameter(Mandatory)][string]$InputPath,
        [Parameter(Mandatory)][string]$OutputPath
    )

    $payload = Read-AssessmentStructuredJson -Path $InputPath
    $result = switch ($Workload) {
        'Graph' { Invoke-AssessmentGraphChild -Payload $payload }
        'ExchangeOnline' { Invoke-AssessmentExchangeChild -Payload $payload }
        'SharePointOnline' { Invoke-AssessmentSharePointChild -Payload $payload }
        'Teams' { Invoke-AssessmentTeamsChild -Payload $payload }
        default { throw ("Unsupported child workload: {0}" -f $Workload) }
    }

    Write-AssessmentStructuredJson -InputObject $result -Path $OutputPath
}

function Invoke-AssessmentChildProcess {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Workload,
        [Parameter(Mandatory)][object]$Payload,
        [Parameter(Mandatory)][string]$OutputDirectory
    )

    $token = '{0}-{1}' -f $Workload, ([guid]::NewGuid().ToString('N'))
    $inputPath = Join-Path $OutputDirectory ("{0}.input.json" -f $token)
    $outputPath = Join-Path $OutputDirectory ("{0}.output.json" -f $token)
    Write-AssessmentStructuredJson -InputObject $Payload -Path $inputPath

    $powershellPath = Get-AssessmentPowerShellExecutablePath
    $scriptPath = if (-not [string]::IsNullOrWhiteSpace($PSCommandPath)) {
        $PSCommandPath
    }
    elseif ($MyInvocation.MyCommand -and -not [string]::IsNullOrWhiteSpace([string]$MyInvocation.MyCommand.Path)) {
        [string]$MyInvocation.MyCommand.Path
    }
    else {
        $null
    }

    if ([string]::IsNullOrWhiteSpace($scriptPath)) {
        throw 'The assessment script path could not be resolved for child-process invocation.'
    }

    $scriptPath = [System.IO.Path]::GetFullPath($scriptPath)
    $arguments = @(
        '-NoLogo',
        '-NoProfile',
        '-ExecutionPolicy',
        'Bypass',
        '-File',
        $scriptPath,
        '-ChildProcessMode',
        '-ChildWorkload',
        $Workload,
        '-ChildInputPath',
        $inputPath,
        '-ChildOutputPath',
        $outputPath
    )

    $launchError = $null
    $exitCode = 0
    try {
        & $powershellPath @arguments | Out-Null
        $exitCode = if ($null -ne $LASTEXITCODE) { [int]$LASTEXITCODE } else { 0 }
    }
    catch {
        $launchError = $_
        $exitCode = 1
    }

    $childResult = $null
    $readError = $null
    if ($null -eq $launchError -and (Test-Path -Path $outputPath -PathType Leaf)) {
        try {
            $childResult = Read-AssessmentStructuredJson -Path $outputPath
        }
        catch {
            $readError = $_
        }
    }

    return [pscustomobject]@{
        Workload   = $Workload
        InputPath  = $inputPath
        OutputPath = $outputPath
        ExitCode   = $exitCode
        LaunchError = $launchError
        ReadError  = $readError
        Result     = $childResult
    }
}

function Resolve-AssessmentChildInvocation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Invocation,
        [Parameter(Mandatory)][string]$FailureType,
        [Parameter(Mandatory)][string]$Stage,
        [Parameter(Mandatory)][string]$Workload,
        [string]$ModuleName = '',
        [string]$EngineName = '',
        [string]$Source = ''
    )

    $artifact = [pscustomobject]@{
        Workload   = [string]$Invocation.Workload
        InputPath  = [string]$Invocation.InputPath
        OutputPath = [string]$Invocation.OutputPath
        ExitCode   = [int]$Invocation.ExitCode
    }

    if ($null -ne $Invocation.Result) {
        return [pscustomobject]@{
            Valid    = $true
            Result    = $Invocation.Result
            Failure   = $null
            Artifact  = $artifact
        }
    }

    $failureMessage = ''
    if ($null -ne $Invocation.LaunchError) {
        $failureMessage = [string]$Invocation.LaunchError.Exception.Message
    }
    elseif ($null -ne $Invocation.ReadError) {
        $failureMessage = [string]$Invocation.ReadError.Exception.Message
    }
    elseif ([int]$Invocation.ExitCode -ne 0) {
        $failureMessage = ("Child process exited with code {0} before a usable result was produced." -f [int]$Invocation.ExitCode)
    }
    else {
        $failureMessage = 'Child process did not produce a readable result file.'
    }

    $errorRecord = $null
    if ($null -ne $Invocation.LaunchError) {
        $errorRecord = $Invocation.LaunchError
    }
    elseif ($null -ne $Invocation.ReadError) {
        $errorRecord = $Invocation.ReadError
    }

    $failure = New-AssessmentFailureRecord `
        -FailureType $FailureType `
        -Stage $Stage `
        -Workload $Workload `
        -ModuleName $ModuleName `
        -EngineName $EngineName `
        -Source $Source `
        -Message $failureMessage `
        -ErrorRecord $errorRecord

    return [pscustomobject]@{
        Valid    = $false
        Result   = $null
        Failure  = $failure
        Artifact = $artifact
    }
}

$coreModule = Resolve-ProjectFilePath -Name 'Internal-Functions' -Candidates @('Internal-Functions.psm1', 'Core\Internal-Functions.psm1')
$contextModule = Resolve-ProjectFilePath -Name 'Assessment-Context' -Candidates @('Assessment-Context.psm1', 'Core\Assessment-Context.psm1')
$m365CollectorModule = Resolve-ProjectFilePath -Name 'M365-Inventory-Collector' -Candidates @('M365-Inventory-Collector.psm1', 'Core\M365-Inventory-Collector.psm1')
$reportModule = Resolve-ProjectFilePath -Name 'New-M365HTMLReport' -Candidates @('New-M365HTMLReport.psm1', 'Reporting\New-M365HTMLReport.psm1') -Optional
$exoEngine = Resolve-ProjectFilePath -Name 'EXO-Check' -Candidates @('EXO-Check.ps1', 'Engines\EXO-Check.ps1') -Optional
$spoEngine = Resolve-ProjectFilePath -Name 'SPO-Check' -Candidates @('SPO-Check.ps1', 'Engines\SPO-Check.ps1') -Optional
$teamsEngine = Resolve-ProjectFilePath -Name 'Teams-Check' -Candidates @('Teams-Check.ps1', 'Engines\Teams-Check.ps1') -Optional
$defenderEngine = Resolve-ProjectFilePath -Name 'Defender-Check' -Candidates @('Defender-Check.ps1', 'Engines\Defender-Check.ps1') -Optional
$remediationPath = Resolve-ProjectFilePath -Name 'RemediationContent' -Candidates @('RemediationContent.json') -Optional

$engines = @()

if ($exoEngine) {
    $engines += @{ Name = 'Exchange Online'; Path = $exoEngine; Enabled = (-not $SkipEXO); ErrorId = 'EXO-ERROR'; Source = 'EXO'; Category = 'Email Security'; ZeroTrustPillar = 'Network' }
}
if ($spoEngine) {
    $engines += @{ Name = 'SharePoint Online'; Path = $spoEngine; Enabled = (-not $SkipSPO); ErrorId = 'SPO-ERROR'; Source = 'SPO'; Category = 'Data Protection'; ZeroTrustPillar = 'Data' }
}
if ($teamsEngine) {
    $engines += @{ Name = 'Teams'; Path = $teamsEngine; Enabled = (-not $SkipTeams); ErrorId = 'TEAMS-ERROR'; Source = 'Teams'; Category = 'Collaboration Security'; ZeroTrustPillar = 'Applications' }
}
if ($defenderEngine) {
    $engines += @{ Name = 'Defender for Office 365'; Path = $defenderEngine; Enabled = (-not $SkipDefender); ErrorId = 'DEF-ERROR'; Source = 'Defender'; Category = 'Threat Protection'; ZeroTrustPillar = 'Network' }
}

$startupProjectFiles = [ordered]@{
    'Assessment-Context.psm1'        = $contextModule
    'Internal-Functions.psm1'        = $coreModule
    'M365-Inventory-Collector.psm1'  = $m365CollectorModule
}
if (-not [string]::IsNullOrWhiteSpace($reportModule)) {
    $startupProjectFiles['New-M365HTMLReport.psm1'] = $reportModule
}
foreach ($engine in @($engines | Where-Object { $_.Enabled })) {
    $startupProjectFiles[("{0}.ps1" -f [string]$engine.Name)] = [string]$engine.Path
}

Invoke-AssessmentStartupCompatibilityCheck `
    -ProjectFiles $startupProjectFiles `
    -CoreModulePath $coreModule `
    -ContextModulePath $contextModule `
    -CollectorModulePath $m365CollectorModule `
    -ReportModulePath $reportModule `
    -Engines @($engines)

if ($PSCmdlet.ParameterSetName -eq 'Child') {
    Invoke-AssessmentChildMode -Workload $ChildWorkload -InputPath $ChildInputPath -OutputPath $ChildOutputPath
    return
}

Import-AssessmentProjectModules `
    -CoreModulePath $coreModule `
    -ContextModulePath $contextModule `
    -CollectorModulePath $m365CollectorModule `
    -ReportModulePath $reportModule

if (-not (Test-Path -Path $OutputPath)) {
    New-Item -Path $OutputPath -ItemType Directory -Force | Out-Null
}

$reportFile = if ([System.IO.Path]::GetExtension($ReportName)) { $ReportName } else { "$ReportName.html" }
$baseName = [System.IO.Path]::GetFileNameWithoutExtension($reportFile)
$runtimeRootPath = Join-Path $OutputPath '.runtime'
$runtimeScratchPath = Join-Path $runtimeRootPath $baseName
if (-not (Test-Path -Path $runtimeScratchPath)) {
    New-Item -Path $runtimeScratchPath -ItemType Directory -Force | Out-Null
}
$htmlOutputPath = Join-Path $OutputPath $reportFile
$rawOutputPath = Join-Path $OutputPath "$baseName.json"
$workbookOutputPath = Join-Path $OutputPath "$baseName.xlsx"
$graphPermissionMap = @(Get-AssessmentGraphPermissionMap)
$assessmentDependencies = @(Get-AssessmentDependencyCatalog)
$mandatoryGraphScopes = @(
    $graphPermissionMap |
        Where-Object { [bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $_ -Name 'Mandatory') -Default $false) } |
        ForEach-Object { [string](Get-AssessmentObjectPropertyValue -Object $_ -Name 'Scope') } |
        Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } |
        Sort-Object -Unique
)
$optionalGraphScopes = @(
    $graphPermissionMap |
        Where-Object { -not [bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $_ -Name 'Mandatory') -Default $false) } |
        ForEach-Object { [string](Get-AssessmentObjectPropertyValue -Object $_ -Name 'Scope') } |
        Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } |
        Sort-Object -Unique
)

$preflight = Invoke-AssessmentPreflightValidation `
    -ExchangeEnabled ([bool](-not $SkipEXO -and $exoEngine)) `
    -SharePointEnabled ([bool](-not $SkipSPO -and $spoEngine)) `
    -TeamsEnabled ([bool](-not $SkipTeams -and $teamsEngine))

$Context = $null
$tenant = $null
$tenantName = ''
$primaryDomain = ''
$initialDomain = ''
$graphContext = $null
$graphContextTemplate = $null
$remediationMap = @{}
$allFindings = @()
$rawOutput = $null
$finalOutput = $null
$coverageGapDetected = $false
$runStatus = 'Completed'
$deliverableReady = $true
$scorePublishable = $true
$failedEngineNames = @()
$engineExecutionFailureNames = @()
$enginePartialEvidenceNames = @()
$engineManualReviewLimitedNames = @()
$coverageWarningTexts = @()
$runGeneratedAtUtc = Get-AssessmentTimestampUtc
$engineRunResults = @()
$htmlAllowDelivery = $true
$scoreResult = [pscustomobject]@{
    OverallScore             = $null
    Earned                   = 0
    Possible                 = 0
    PillarScores             = @()
    CoverageIncomplete       = $false
    CoverageWarnings         = @()
    FailedEngines            = @()
    ManualReviewHeavyPillars = @()
}
$publishedScoreResult = $scoreResult
$workbookExport = Get-Command -Name 'Export-AssessmentToWorkbook' -ErrorAction SilentlyContinue
$workbookExportResult = New-AssessmentWorkbookExportResult -ExportMode 'NotAvailable' -DependencyAvailable $false -Succeeded $false
$htmlGenerated = $false
$htmlExportResult = New-AssessmentHtmlExportResult -OutputPath $htmlOutputPath -AllowHtmlDelivery:$htmlAllowDelivery -DeliverableReady:$false -WatermarkedAsDiagnostic:$true
$reportDownloadLink = ''
$jsonDownloadLink = Get-RelativeOutputLink -BasePath $htmlOutputPath -TargetPath $rawOutputPath
$currentPhase = 'Initialization'
$runWarnings = New-Object System.Collections.ArrayList
$runErrors = New-Object System.Collections.ArrayList
$runFailures = New-Object System.Collections.ArrayList
$coverageFailures = New-Object System.Collections.ArrayList
$childArtifacts = New-Object System.Collections.ArrayList
$engineNameBySource = @{}
foreach ($engine in @($engines | Where-Object { $_.Enabled })) {
    $engineNameBySource[[string]$engine.Source] = [string]$engine.Name
}
$graphResolved = $null
$graphChild = $null
$exoResolved = $null
$exoChild = $null
$spoResolved = $null
$spoChild = $null
$teamsResolved = $null
$teamsChild = $null

$connectionResults = [ordered]@{
    Graph = New-ConnectionStatusRecord `
        -Workload 'Graph' `
        -ModuleName 'Microsoft.Graph.Authentication' `
        -AuthMode 'BrowserInteractive' `
        -Required $true `
        -Target $TenantId
    ExchangeOnline = New-ConnectionStatusRecord `
        -Workload 'Exchange Online' `
        -ModuleName 'ExchangeOnlineManagement' `
        -AuthMode 'BrowserInteractiveNoWAM' `
        -Required ([bool](-not $SkipEXO -and $exoEngine)) `
        -Target ''
    SharePointOnline = New-ConnectionStatusRecord `
        -Workload 'SharePoint Online' `
        -ModuleName 'Microsoft.Online.SharePoint.PowerShell' `
        -AuthMode 'BrowserOrderedAttempts' `
        -Required ([bool](-not $SkipSPO -and $spoEngine)) `
        -Target ''
    MicrosoftTeams = New-ConnectionStatusRecord `
        -Workload 'Microsoft Teams' `
        -ModuleName 'MicrosoftTeams' `
        -AuthMode 'BrowserInteractive' `
        -Required ([bool](-not $SkipTeams -and $teamsEngine)) `
        -Target $TenantId
    Teams = New-ConnectionStatusRecord `
        -Workload 'Teams' `
        -ModuleName 'MicrosoftTeams' `
        -AuthMode 'BrowserInteractive' `
        -Required ([bool](-not $SkipTeams -and $teamsEngine)) `
        -Target $TenantId
    Defender = New-ConnectionStatusRecord `
        -Workload 'Defender' `
        -ModuleName 'Graph+ExchangeOnline' `
        -AuthMode 'Derived' `
        -Required ([bool](-not $SkipDefender -and $defenderEngine)) `
        -Target $TenantId
}

try {
    $currentPhase = 'PreflightValidation'
    foreach ($issue in @($preflight.BlockingIssues)) {
        Add-AssessmentRunWarning -Collection $runWarnings -Message ("Preflight issue: {0}" -f [string]$issue)
    }
    foreach ($risk in @($preflight.ConflictRisks)) {
        Add-AssessmentRunWarning -Collection $runWarnings -Message ("Preflight warning: {0}" -f [string](Get-AssessmentObjectPropertyValue -Object $risk -Name 'Message'))
    }
    foreach ($moduleDiagnostic in @($preflight.ModuleDiagnostics)) {
        foreach ($warningText in @(Get-AssessmentStringArray -Items (Get-AssessmentObjectPropertyValue -Object $moduleDiagnostic -Name 'Warnings'))) {
            Add-AssessmentRunWarning -Collection $runWarnings -Message ("Preflight module warning [{0}]: {1}" -f [string](Get-AssessmentObjectPropertyValue -Object $moduleDiagnostic -Name 'ModuleName'), $warningText)
        }
    }
    if (-not [bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $preflight.Runtime -Name 'Supported') -Default $false)) {
        throw (@($preflight.BlockingIssues) -join '; ')
    }

    $requiredRemediationKeys = Get-RequiredRemediationKeys -Engines $engines
    if ([string]::IsNullOrWhiteSpace($remediationPath) -or -not (Test-Path -Path $remediationPath)) {
        Add-AssessmentRunWarning -Collection $runWarnings -Message ("RemediationContent.json not found at '{0}'. Remediation fields will be empty in the report. Add the file and rerun for full output." -f $remediationPath)
        $remediationMap = @{}
    }
    else {
        Write-Host 'Loading remediation content...'
        $remObj = Get-Content -Path $remediationPath -Raw -Encoding UTF8 | ConvertFrom-Json
        foreach ($p in $remObj.PSObject.Properties) {
            if ($p.Name -like '$*') { continue }
            $remediationMap[[string]$p.Name] = $p.Value
        }
        Invoke-AssessmentStage -StageName 'RemediationMapValidation' -ScriptBlock {
            Test-RemediationMap -RemediationMap $remediationMap -RequiredKeys @($requiredRemediationKeys | Sort-Object -Unique) | Out-Null
        } | Out-Null
    }

    $projectPaths = [ordered]@{
        CoreModule      = $coreModule
        ContextModule   = $contextModule
        CollectorModule = $m365CollectorModule
    }
    $selectedModulePaths = $preflight.SelectedModulePaths

    $currentPhase = 'GraphChild'
    Write-Host 'Running Graph workload in isolated child process...'
    $graphInvocation = Invoke-AssessmentChildProcess -Workload 'Graph' -Payload @{
        TenantId            = $TenantId
        ClientId            = $ClientId
        SharePointAdminUrl  = $SharePointAdminUrl
        OutputPath          = $OutputPath
        RawOutputPath       = $rawOutputPath
        HtmlOutputPath      = $htmlOutputPath
        ExecutionMode       = $ExecutionMode
        MandatoryScopes     = @($mandatoryGraphScopes)
        OptionalScopes      = @($optionalGraphScopes)
        PermissionMap       = @($graphPermissionMap)
        RemediationMap      = $remediationMap
        ProjectPaths        = $projectPaths
        SelectedModulePaths = $selectedModulePaths
        DefenderEnabled     = [bool](-not $SkipDefender -and $defenderEngine)
        DefenderEnginePath  = $defenderEngine
        ExchangeEnabled     = [bool](-not $SkipEXO -and $exoEngine)
        SharePointEnabled   = [bool](-not $SkipSPO -and $spoEngine)
        TeamsEnabled        = [bool](-not $SkipTeams -and $teamsEngine)
    } -OutputDirectory $runtimeScratchPath
    $graphResolved = Resolve-AssessmentChildInvocation -Invocation $graphInvocation -FailureType 'ChildProcessFailure' -Stage 'ChildProcessGraph' -Workload 'Graph' -ModuleName 'Microsoft.Graph.Authentication' -EngineName 'Graph'
    [void]$childArtifacts.Add($graphResolved.Artifact)

    $graphFindings = @()
    $sharedGraphEvidence = $null
    $graphDefenderEvidenceBase = $null
    $sharePointAdminResolution = $null
    if ($graphResolved.Valid) {
        $graphChild = $graphResolved.Result
        Add-AssessmentListItems -Collection $runFailures -Items (Get-AssessmentObjectPropertyValue -Object $graphChild -Name 'RunFailures')
        Add-AssessmentListItems -Collection $coverageFailures -Items (Get-AssessmentObjectPropertyValue -Object $graphChild -Name 'CoverageFailures')

        $graphRecord = Get-AssessmentObjectPropertyValue -Object (Get-AssessmentObjectPropertyValue -Object $graphChild -Name 'ConnectionResults') -Name 'Graph'
        if ($null -ne $graphRecord) {
            $connectionResults.Graph = Normalize-ConnectionStatusRecord -Record $graphRecord -Fallback $connectionResults.Graph
        }
        else {
            $graphFailureRecord = ConvertTo-AssessmentObjectArray -InputObject (Get-AssessmentObjectPropertyValue -Object $graphChild -Name 'CoverageFailures') |
                Where-Object { [string](Get-AssessmentObjectPropertyValue -Object $_ -Name 'Workload') -eq 'Graph' } |
                Select-Object -First 1
            if ($null -ne $graphFailureRecord) {
                $connectionResults.Graph.Attempted = $true
                $connectionResults.Graph.Connected = $false
                $connectionResults.Graph.FailureMessage = [string](Get-AssessmentObjectPropertyValue -Object $graphFailureRecord -Name 'Message')
                $connectionResults.Graph.ExceptionType = [string](Get-AssessmentObjectPropertyValue -Object $graphFailureRecord -Name 'ExceptionType')
                $connectionResults.Graph.TimestampUtc = Get-AssessmentTimestampUtc
            }
        }
        $graphMetadata = Get-AssessmentObjectPropertyValue -Object $graphChild -Name 'Metadata'
        $tenantMetadata = Get-AssessmentObjectPropertyValue -Object $graphMetadata -Name 'TenantMetadata'
        if ($null -ne $tenantMetadata) {
            $tenant = [pscustomobject]@{
                id          = [string](Get-AssessmentObjectPropertyValue -Object $tenantMetadata -Name 'TenantId')
                displayName = [string](Get-AssessmentObjectPropertyValue -Object $tenantMetadata -Name 'TenantName')
            }
            $tenantName = [string]$tenant.displayName
            $primaryDomain = [string](Get-AssessmentObjectPropertyValue -Object $tenantMetadata -Name 'PrimaryDomain')
            $initialDomain = [string](Get-AssessmentObjectPropertyValue -Object $tenantMetadata -Name 'InitialDomain')
        }
        $sharePointAdminResolution = Get-AssessmentObjectPropertyValue -Object $graphMetadata -Name 'SharePointAdminResolution'
        $graphContextTemplate = Get-AssessmentObjectPropertyValue -Object $graphMetadata -Name 'ContextTemplate'
        $graphContext = Get-AssessmentObjectPropertyValue -Object $graphContextTemplate -Name 'GraphContext'
        $sharedGraphEvidence = Get-AssessmentObjectPropertyValue -Object $graphMetadata -Name 'SharedGraphEvidence'
        $graphDefenderEvidenceBase = Get-AssessmentObjectPropertyValue -Object $graphMetadata -Name 'GraphDefenderEvidenceBase'
        $graphFindings = Normalize-AssessmentFindingCollection -Findings (Get-AssessmentObjectPropertyValue -Object $graphChild -Name 'Findings')
    }
    else {
        [void]$runFailures.Add($graphResolved.Failure)
        [void]$coverageFailures.Add($graphResolved.Failure)
        $connectionResults.Graph.Attempted = $true
        $connectionResults.Graph.Connected = $false
        $connectionResults.Graph.FailureMessage = [string]$graphResolved.Failure.Message
        $connectionResults.Graph.ExceptionType = [string]$graphResolved.Failure.ExceptionType
        $connectionResults.Graph.TimestampUtc = Get-AssessmentTimestampUtc
        Add-AssessmentRunWarning -Collection $runWarnings -Message ("Graph child process failed: {0}" -f [string]$graphResolved.Failure.Message)
        if (-not [string]::IsNullOrWhiteSpace($SharePointAdminUrl)) {
            $sharePointAdminResolution = [pscustomobject]@{
                ResolvedUrl      = $SharePointAdminUrl.Trim()
                CandidateUrls    = @($SharePointAdminUrl.Trim())
                ResolutionSource = 'ExplicitParameter'
                IsGuessed        = $false
            }
        }
        if (-not $SkipDefender -and $defenderEngine) {
            $allFindings += New-AssessmentCoverageFinding -Id 'DEF-ERROR' -Title 'Defender for Office 365 engine coverage failure' -WhyItMatters 'Microsoft Graph metadata and Defender evidence could not be collected because the Graph child process failed.' -Category 'Threat Protection' -Source 'Defender' -ZeroTrustPillar 'Network' -FailureType 'ChildProcessFailure' -Stage 'ChildProcessGraph' -ErrorText ([string]$graphResolved.Failure.Message)
        }
    }

    if ($null -eq $tenant) {
        $tenant = [pscustomobject]@{ id = $TenantId; displayName = $tenantName }
    }

    $connectionResults.ExchangeOnline.Target = $primaryDomain
    $connectionResults.MicrosoftTeams.Target = $TenantId
    $connectionResults.Teams.Target = $TenantId
    if ($null -ne $sharePointAdminResolution) {
        $connectionResults.SharePointOnline.Target = [string](Get-AssessmentObjectPropertyValue -Object $sharePointAdminResolution -Name 'ResolvedUrl')
        $connectionResults.SharePointOnline.ResolutionSource = [string](Get-AssessmentObjectPropertyValue -Object $sharePointAdminResolution -Name 'ResolutionSource')
        $connectionResults.SharePointOnline.IsGuessed = [bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $sharePointAdminResolution -Name 'IsGuessed') -Default $false)
        $connectionResults.SharePointOnline.CandidateTargets = @(Get-AssessmentStringArray -Items (Get-AssessmentObjectPropertyValue -Object $sharePointAdminResolution -Name 'CandidateUrls'))
    }

    $Context = New-NormalizedAssessmentContext -Template $graphContextTemplate -TenantId $TenantId -TenantName $tenantName -PrimaryDomain $primaryDomain -InitialDomain $initialDomain -OutputPath $OutputPath -RawOutputPath $rawOutputPath -HtmlOutputPath $htmlOutputPath -RemediationMap $remediationMap -ConnectionResults $connectionResults -ExecutionMode $ExecutionMode
    $tenant = [pscustomobject]@{ id = $Context.TenantId; displayName = $Context.TenantName }
    $tenantName = [string]$Context.TenantName
    $primaryDomain = [string]$Context.TenantPrimaryDomain
    $initialDomain = if ($Context.PSObject.Properties.Name -contains 'TenantInitialDomain') { [string]$Context.TenantInitialDomain } else { $initialDomain }

    $defenderFindings = @()
    $graphDefenderFindings = @()
    if ($connectionResults.ExchangeOnline.Required) {
        $currentPhase = 'ExchangeOnlineChild'
        Write-Host 'Running Exchange Online workload in isolated child process...'
        $exoInvocation = Invoke-AssessmentChildProcess -Workload 'ExchangeOnline' -Payload @{
            TenantId                = $TenantId
            TenantName              = $tenantName
            ClientId                = $ClientId
            PrimaryDomain           = $primaryDomain
            InitialDomain           = $initialDomain
            Organization            = if ([string]::IsNullOrWhiteSpace($primaryDomain) -and $TenantId -like '*.*') { $TenantId } else { $primaryDomain }
            OutputPath              = $OutputPath
            RawOutputPath           = $rawOutputPath
            HtmlOutputPath          = $htmlOutputPath
            ExecutionMode           = $ExecutionMode
            RemediationMap          = $remediationMap
            ContextTemplate         = $graphContextTemplate
            ProjectPaths            = $projectPaths
            SelectedModulePaths     = $selectedModulePaths
            GraphConnected          = [bool]$connectionResults.Graph.Connected
            SharedGraphEvidence     = $sharedGraphEvidence
            EXOEnginePath           = $exoEngine
            DefenderEnabled         = [bool](-not $SkipDefender -and $defenderEngine)
            DefenderEnginePath      = $defenderEngine
            GraphDefenderEvidenceBase = $graphDefenderEvidenceBase
        } -OutputDirectory $runtimeScratchPath
        $exoResolved = Resolve-AssessmentChildInvocation -Invocation $exoInvocation -FailureType 'ChildProcessFailure' -Stage 'ChildProcessExchangeOnline' -Workload 'Exchange Online' -ModuleName 'ExchangeOnlineManagement' -EngineName 'Exchange Online' -Source 'EXO'
        [void]$childArtifacts.Add($exoResolved.Artifact)

        if ($exoResolved.Valid) {
            $exoChild = $exoResolved.Result
            Add-AssessmentListItems -Collection $runFailures -Items (Get-AssessmentObjectPropertyValue -Object $exoChild -Name 'RunFailures')
            Add-AssessmentListItems -Collection $coverageFailures -Items (Get-AssessmentObjectPropertyValue -Object $exoChild -Name 'CoverageFailures')
            $exoRecord = Get-AssessmentObjectPropertyValue -Object (Get-AssessmentObjectPropertyValue -Object $exoChild -Name 'ConnectionResults') -Name 'ExchangeOnline'
            if ($null -ne $exoRecord) {
                $connectionResults.ExchangeOnline = Normalize-ConnectionStatusRecord -Record $exoRecord -Fallback $connectionResults.ExchangeOnline
            }
            else {
                $exoFailureRecord = ConvertTo-AssessmentObjectArray -InputObject (Get-AssessmentObjectPropertyValue -Object $exoChild -Name 'CoverageFailures') |
                    Where-Object { [string](Get-AssessmentObjectPropertyValue -Object $_ -Name 'Workload') -eq 'Exchange Online' } |
                    Select-Object -First 1
                if ($null -ne $exoFailureRecord) {
                    $connectionResults.ExchangeOnline.Attempted = $true
                    $connectionResults.ExchangeOnline.Connected = $false
                    $connectionResults.ExchangeOnline.FailureMessage = [string](Get-AssessmentObjectPropertyValue -Object $exoFailureRecord -Name 'Message')
                    $connectionResults.ExchangeOnline.ExceptionType = [string](Get-AssessmentObjectPropertyValue -Object $exoFailureRecord -Name 'ExceptionType')
                    $connectionResults.ExchangeOnline.TimestampUtc = Get-AssessmentTimestampUtc
                }
            }

            $exoChildFindings = Normalize-AssessmentFindingCollection -Findings (Get-AssessmentObjectPropertyValue -Object $exoChild -Name 'Findings') -DefaultCategory 'Email Security' -DefaultSource 'EXO' -DefaultZeroTrustPillar 'Network'
            $allFindings += @($exoChildFindings | Where-Object { [string]$_.Source -ne 'Defender' })
            $defenderFindings = @($exoChildFindings | Where-Object { [string]$_.Source -eq 'Defender' })
        }
        else {
            [void]$runFailures.Add($exoResolved.Failure)
            [void]$coverageFailures.Add($exoResolved.Failure)
            $connectionResults.ExchangeOnline.Attempted = $true
            $connectionResults.ExchangeOnline.Connected = $false
            $connectionResults.ExchangeOnline.FailureMessage = [string]$exoResolved.Failure.Message
            $connectionResults.ExchangeOnline.ExceptionType = [string]$exoResolved.Failure.ExceptionType
            $connectionResults.ExchangeOnline.TimestampUtc = Get-AssessmentTimestampUtc
            Add-AssessmentRunWarning -Collection $runWarnings -Message ("Exchange Online child process failed: {0}" -f [string]$exoResolved.Failure.Message)
        }
    }

    if ($connectionResults.SharePointOnline.Required) {
        $currentPhase = 'SharePointOnlineChild'
        Write-Host 'Running SharePoint Online workload in isolated child process...'
        $spoInvocation = Invoke-AssessmentChildProcess -Workload 'SharePointOnline' -Payload @{
            TenantId               = $TenantId
            TenantName             = $tenantName
            PrimaryDomain          = $primaryDomain
            InitialDomain          = $initialDomain
            OutputPath             = $OutputPath
            RawOutputPath          = $rawOutputPath
            HtmlOutputPath         = $htmlOutputPath
            ExecutionMode          = $ExecutionMode
            RemediationMap         = $remediationMap
            ContextTemplate        = $graphContextTemplate
            ProjectPaths           = $projectPaths
            SelectedModulePaths    = $selectedModulePaths
            GraphConnected         = [bool]$connectionResults.Graph.Connected
            SharedGraphEvidence    = $sharedGraphEvidence
            SharePointAdminResolution = $sharePointAdminResolution
            SPOEnginePath          = $spoEngine
        } -OutputDirectory $runtimeScratchPath
        $spoResolved = Resolve-AssessmentChildInvocation -Invocation $spoInvocation -FailureType 'ChildProcessFailure' -Stage 'ChildProcessSharePointOnline' -Workload 'SharePoint Online' -ModuleName 'Microsoft.Online.SharePoint.PowerShell' -EngineName 'SharePoint Online' -Source 'SPO'
        [void]$childArtifacts.Add($spoResolved.Artifact)

        if ($spoResolved.Valid) {
            $spoChild = $spoResolved.Result
            Add-AssessmentListItems -Collection $runFailures -Items (Get-AssessmentObjectPropertyValue -Object $spoChild -Name 'RunFailures')
            Add-AssessmentListItems -Collection $coverageFailures -Items (Get-AssessmentObjectPropertyValue -Object $spoChild -Name 'CoverageFailures')
            $spoRecord = Get-AssessmentObjectPropertyValue -Object (Get-AssessmentObjectPropertyValue -Object $spoChild -Name 'ConnectionResults') -Name 'SharePointOnline'
            if ($null -ne $spoRecord) {
                $connectionResults.SharePointOnline = Normalize-ConnectionStatusRecord -Record $spoRecord -Fallback $connectionResults.SharePointOnline
            }
            else {
                $spoFailureRecord = ConvertTo-AssessmentObjectArray -InputObject (Get-AssessmentObjectPropertyValue -Object $spoChild -Name 'CoverageFailures') |
                    Where-Object { [string](Get-AssessmentObjectPropertyValue -Object $_ -Name 'Workload') -eq 'SharePoint Online' } |
                    Select-Object -First 1
                if ($null -ne $spoFailureRecord) {
                    $connectionResults.SharePointOnline.Attempted = $true
                    $connectionResults.SharePointOnline.Connected = $false
                    $connectionResults.SharePointOnline.FailureMessage = [string](Get-AssessmentObjectPropertyValue -Object $spoFailureRecord -Name 'Message')
                    $connectionResults.SharePointOnline.ExceptionType = [string](Get-AssessmentObjectPropertyValue -Object $spoFailureRecord -Name 'ExceptionType')
                    $connectionResults.SharePointOnline.TimestampUtc = Get-AssessmentTimestampUtc
                }
            }
            $allFindings += Normalize-AssessmentFindingCollection -Findings (Get-AssessmentObjectPropertyValue -Object $spoChild -Name 'Findings') -DefaultCategory 'Data Protection' -DefaultSource 'SPO' -DefaultZeroTrustPillar 'Data'
        }
        else {
            [void]$runFailures.Add($spoResolved.Failure)
            [void]$coverageFailures.Add($spoResolved.Failure)
            $connectionResults.SharePointOnline.Attempted = $true
            $connectionResults.SharePointOnline.Connected = $false
            $connectionResults.SharePointOnline.FailureMessage = [string]$spoResolved.Failure.Message
            $connectionResults.SharePointOnline.ExceptionType = [string]$spoResolved.Failure.ExceptionType
            $connectionResults.SharePointOnline.TimestampUtc = Get-AssessmentTimestampUtc
            Add-AssessmentRunWarning -Collection $runWarnings -Message ("SharePoint Online child process failed: {0}" -f [string]$spoResolved.Failure.Message)
        }
    }

    if ($connectionResults.MicrosoftTeams.Required) {
        $currentPhase = 'TeamsChild'
        Write-Host 'Running Microsoft Teams workload in isolated child process...'
        $teamsInvocation = Invoke-AssessmentChildProcess -Workload 'Teams' -Payload @{
            TenantId            = $TenantId
            TenantName          = $tenantName
            PrimaryDomain       = $primaryDomain
            InitialDomain       = $initialDomain
            OutputPath          = $OutputPath
            RawOutputPath       = $rawOutputPath
            HtmlOutputPath      = $htmlOutputPath
            ExecutionMode       = $ExecutionMode
            RemediationMap      = $remediationMap
            ContextTemplate     = $graphContextTemplate
            ProjectPaths        = $projectPaths
            SelectedModulePaths = $selectedModulePaths
            GraphConnected      = [bool]$connectionResults.Graph.Connected
            SharedGraphEvidence = $sharedGraphEvidence
            TeamsEnginePath     = $teamsEngine
        } -OutputDirectory $runtimeScratchPath
        $teamsResolved = Resolve-AssessmentChildInvocation -Invocation $teamsInvocation -FailureType 'ChildProcessFailure' -Stage 'ChildProcessTeams' -Workload 'Microsoft Teams' -ModuleName 'MicrosoftTeams' -EngineName 'Teams' -Source 'Teams'
        [void]$childArtifacts.Add($teamsResolved.Artifact)

        if ($teamsResolved.Valid) {
            $teamsChild = $teamsResolved.Result
            Add-AssessmentListItems -Collection $runFailures -Items (Get-AssessmentObjectPropertyValue -Object $teamsChild -Name 'RunFailures')
            Add-AssessmentListItems -Collection $coverageFailures -Items (Get-AssessmentObjectPropertyValue -Object $teamsChild -Name 'CoverageFailures')
            $teamsRecord = Get-AssessmentObjectPropertyValue -Object (Get-AssessmentObjectPropertyValue -Object $teamsChild -Name 'ConnectionResults') -Name 'MicrosoftTeams'
            if ($null -ne $teamsRecord) {
                $connectionResults.MicrosoftTeams = Normalize-ConnectionStatusRecord -Record $teamsRecord -Fallback $connectionResults.MicrosoftTeams
                $teamsAliasRecord = Get-AssessmentObjectPropertyValue -Object (Get-AssessmentObjectPropertyValue -Object $teamsChild -Name 'ConnectionResults') -Name 'Teams'
                if ($null -ne $teamsAliasRecord) {
                    $connectionResults.Teams = Normalize-ConnectionStatusRecord -Record $teamsAliasRecord -Fallback $connectionResults.Teams
                }
            }
            else {
                $teamsFailureRecord = ConvertTo-AssessmentObjectArray -InputObject (Get-AssessmentObjectPropertyValue -Object $teamsChild -Name 'CoverageFailures') |
                    Where-Object { [string](Get-AssessmentObjectPropertyValue -Object $_ -Name 'Workload') -in @('Microsoft Teams', 'Teams') } |
                    Select-Object -First 1
                if ($null -ne $teamsFailureRecord) {
                    $connectionResults.MicrosoftTeams.Attempted = $true
                    $connectionResults.MicrosoftTeams.Connected = $false
                    $connectionResults.MicrosoftTeams.FailureMessage = [string](Get-AssessmentObjectPropertyValue -Object $teamsFailureRecord -Name 'Message')
                    $connectionResults.MicrosoftTeams.ExceptionType = [string](Get-AssessmentObjectPropertyValue -Object $teamsFailureRecord -Name 'ExceptionType')
                    $connectionResults.MicrosoftTeams.TimestampUtc = Get-AssessmentTimestampUtc
                    $connectionResults.Teams = Normalize-ConnectionStatusRecord -Record $connectionResults.MicrosoftTeams -Fallback $connectionResults.Teams
                }
            }
            $allFindings += Normalize-AssessmentFindingCollection -Findings (Get-AssessmentObjectPropertyValue -Object $teamsChild -Name 'Findings') -DefaultCategory 'Collaboration Security' -DefaultSource 'Teams' -DefaultZeroTrustPillar 'Applications'
        }
        else {
            [void]$runFailures.Add($teamsResolved.Failure)
            [void]$coverageFailures.Add($teamsResolved.Failure)
            $connectionResults.MicrosoftTeams.Attempted = $true
            $connectionResults.MicrosoftTeams.Connected = $false
            $connectionResults.MicrosoftTeams.FailureMessage = [string]$teamsResolved.Failure.Message
            $connectionResults.MicrosoftTeams.ExceptionType = [string]$teamsResolved.Failure.ExceptionType
            $connectionResults.MicrosoftTeams.TimestampUtc = Get-AssessmentTimestampUtc
            $connectionResults.Teams = Normalize-ConnectionStatusRecord -Record $connectionResults.MicrosoftTeams -Fallback $connectionResults.Teams
            Add-AssessmentRunWarning -Collection $runWarnings -Message ("Microsoft Teams child process failed: {0}" -f [string]$teamsResolved.Failure.Message)
        }
    }

    $connectionResults.Defender.Attempted = [bool](-not $SkipDefender -and $defenderEngine)
    $connectionResults.Defender.Connected = [bool]$connectionResults.Graph.Connected
    $connectionResults.Defender.TimestampUtc = Get-AssessmentTimestampUtc
    if (-not [bool]$connectionResults.Graph.Connected) {
        $connectionResults.Defender.FailureMessage = 'Defender assessment requires Graph connectivity.'
    }
    elseif (-not [bool]$connectionResults.ExchangeOnline.Connected) {
        $connectionResults.Defender.FailureMessage = 'Defender assessment can run with Graph only, but Exchange Online evidence will be partial or unavailable.'
    }
    else {
        $connectionResults.Defender.FailureMessage = ''
    }

    if (-not $SkipDefender -and $defenderEngine) {
        $graphDefenderFindings = @($graphFindings | Where-Object { [string]$_.Source -eq 'Defender' })
        if (@($defenderFindings).Count -gt 0) {
            $allFindings += @($defenderFindings)
        }
        elseif (
            -not $connectionResults.ExchangeOnline.Required -or
            $null -eq $exoResolved -or
            -not [bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $exoResolved -Name 'Valid') -Default $false) -or
            -not [bool]$connectionResults.ExchangeOnline.Connected -or
            -not [bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $exoChild -Name 'ChildSucceeded') -Default $false)
        ) {
            if (@($graphDefenderFindings).Count -gt 0) {
                if ([bool]$connectionResults.ExchangeOnline.Connected) {
                    $graphDefenderFindings = Sync-AssessmentDefenderFallbackFindings -Findings @($graphDefenderFindings) -ExchangeOnlineConnected:$true
                    Add-AssessmentRunWarning -Collection $runWarnings -Message 'Defender findings used the Graph fallback path after Exchange Online connected, so Exchange supplemental evidence is marked as partially collected rather than disconnected.'
                }
                else {
                    Add-AssessmentRunWarning -Collection $runWarnings -Message 'Defender findings are using the Graph-only fallback path because Exchange Online supplemental evidence was unavailable.'
                }
                $allFindings += @($graphDefenderFindings)
            }
        }
    }

    $Context = New-NormalizedAssessmentContext -Template $graphContextTemplate -TenantId $TenantId -TenantName $tenantName -PrimaryDomain $primaryDomain -InitialDomain $initialDomain -OutputPath $OutputPath -RawOutputPath $rawOutputPath -HtmlOutputPath $htmlOutputPath -RemediationMap $remediationMap -ConnectionResults $connectionResults -ExecutionMode $ExecutionMode
    if ($Context.Cache -is [System.Collections.IDictionary]) {
        if ($null -ne $sharedGraphEvidence) {
            $Context.Cache['SharedGraphEvidence'] = $sharedGraphEvidence
        }
        $Context.Cache['RuntimeConnectionState'] = [ordered]@{
            Graph            = [bool]$connectionResults.Graph.Connected
            ExchangeOnline   = [bool]$connectionResults.ExchangeOnline.Connected
            SharePointOnline = [bool]$connectionResults.SharePointOnline.Connected
            MicrosoftTeams   = [bool]$connectionResults.MicrosoftTeams.Connected
            Teams            = [bool]$connectionResults.Teams.Connected
            Defender         = [bool]$connectionResults.Defender.Connected
        }
    }

    $allFindings = Normalize-AssessmentFindingCollection -Findings @($allFindings)


    $scorePolicyPublishable = $true
    $errorFindingEngines = @()
    $currentPhase = 'ScoringFindings'
    try {
        if (@($allFindings).Count -gt 0) {
            $allFindings = Sort-FindingsBySeverity -Findings @($allFindings)
        }
        else {
            $allFindings = @()
        }
        $scorePolicy = [ordered]@{
            ScoringMode                  = $ExecutionMode
            WithholdScoreOnEngineFailure = [bool]($ExecutionMode -eq 'Strict')
            WithholdScoreOnCoverageGap   = [bool]($ExecutionMode -eq 'Strict')
        }
        $scoreResult = Invoke-CompatibleAssessmentCommand -Name 'Get-PostureScore' -Parameters @{ Findings = @($allFindings); ScoringPolicy = $scorePolicy }
        if ($null -ne $scoreResult) {
            $scorePublishableProperty = $scoreResult.PSObject.Properties['ScorePublishable']
            if ($null -ne $scorePublishableProperty) {
                try {
                    $scorePolicyPublishable = [System.Convert]::ToBoolean($scorePublishableProperty.Value)
                }
                catch {
                    $scorePolicyPublishable = $true
                }
            }
        }

        $errorFindingEngines = @(
            foreach ($finding in @($allFindings | Where-Object {
                [string]$_.Status -eq 'Error' -and
                (
                    [string]$_.Id -in @('EXO-ERROR', 'SPO-ERROR', 'TEAMS-ERROR', 'DEF-ERROR') -or
                    [bool]$_.Evidence.CoverageFailure
                )
            })) {
                $findingSource = [string]$finding.Source
                if (-not [string]::IsNullOrWhiteSpace($findingSource) -and $engineNameBySource.ContainsKey($findingSource)) {
                    $engineNameBySource[$findingSource]
                }
            }
        ) | Sort-Object -Unique
    }
    catch {
        $scoreFailure = New-AssessmentFailureRecord `
            -FailureType 'ScoreComputationFailure' `
            -Stage 'ScoreComputation' `
            -Workload 'Assessment Scoring' `
            -Message $_.Exception.Message `
            -ErrorRecord $_
        [void]$runFailures.Add($scoreFailure)
        [void]$coverageFailures.Add($scoreFailure)
        Add-AssessmentRunWarning -Collection $runWarnings -Message ("Score computation failed; posture score will be withheld. Phase={0}. Error={1}" -f $currentPhase, $_.Exception.Message)
        $scoreResult = [pscustomobject]@{
            OverallScore             = $null
            Earned                   = 0
            Possible                 = 0
            ScorePublishable         = $false
            ScoreWithheldReasons     = @('Score withheld: the scoring pipeline failed before a publishable score could be produced.')
            ScoringMode              = $ExecutionMode
            RunStatus                = 'FailedCoverageGate'
            PillarScores             = @()
            CoverageFailures         = @($coverageFailures)
            CoverageIncomplete       = $true
            CoverageWarnings         = @("Score computation failed: $($_.Exception.Message)")
            FailedEngines            = @()
            ManualReviewHeavyPillars = @()
        }
        $scorePolicyPublishable = $false
        $errorFindingEngines = @()
    }

    $failedEngineNames = @(
        foreach ($failure in @($coverageFailures)) {
            if (-not [string]::IsNullOrWhiteSpace([string]$failure.EngineName)) {
                [string]$failure.EngineName
            }
            elseif (-not [string]::IsNullOrWhiteSpace([string]$failure.Workload)) {
                [string]$failure.Workload
            }
        }
        foreach ($engineName in @($scoreResult.FailedEngines)) {
            [string]$engineName
        }
        foreach ($engineName in @($errorFindingEngines)) {
            [string]$engineName
        }
    ) | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } | Sort-Object -Unique

    $coverageWarningTexts = @(
        foreach ($warning in @($scoreResult.CoverageWarnings)) {
            [string]$warning
        }
        foreach ($failure in @($coverageFailures)) {
            if (-not [string]::IsNullOrWhiteSpace([string]$failure.Message)) {
                "Coverage failure [$([string]$failure.Workload)]: $([string]$failure.Message)"
            }
        }
    ) | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } | Sort-Object -Unique

    $mandatoryCoverageIncomplete = (
        @($coverageFailures).Count -gt 0 -or
        @($errorFindingEngines).Count -gt 0
    )
    $coverageGapDetected = ([bool]$mandatoryCoverageIncomplete -or [bool]$scoreResult.CoverageIncomplete)

    if ($mandatoryCoverageIncomplete) {
        $failedEngineLabel = if (@($failedEngineNames).Count -gt 0) { @($failedEngineNames) -join ', ' } else { 'none listed' }
        Add-AssessmentRunWarning -Collection $runWarnings -Message ("Coverage incomplete. Failed or incomplete engines: {0}" -f $failedEngineLabel)
    }
    elseif ($scoreResult.CoverageIncomplete) {
        Add-AssessmentRunWarning -Collection $runWarnings -Message 'Coverage warnings were recorded for this run. Manual review remains necessary for one or more domains.'
    }

    if ($ExecutionMode -eq 'Strict' -and ($mandatoryCoverageIncomplete -or -not $scorePolicyPublishable)) {
        $runStatus = 'FailedCoverageGate'
        $deliverableReady = $false
        $scorePublishable = $false
        Add-AssessmentRunWarning -Collection $runWarnings -Message 'Strict execution mode blocked score publication because mandatory coverage gates failed.'
    }
    elseif ($coverageGapDetected) {
        $runStatus = 'CompletedWithCoverageGaps'
        $deliverableReady = -not $mandatoryCoverageIncomplete
        $scorePublishable = [bool]$scorePolicyPublishable
    }
    else {
        $runStatus = 'Completed'
        $deliverableReady = $true
        $scorePublishable = [bool]$scorePolicyPublishable
    }

    $publishedScoreResult = Get-PublishedScoreSummary `
        -ScoreSummary $scoreResult `
        -ScorePublishable $scorePublishable `
        -AdditionalCoverageWarnings @($coverageWarningTexts)
    $publishedScoreResult | Add-Member -NotePropertyName 'CoverageFailures' -NotePropertyValue @($coverageFailures) -Force

    if ($workbookExport) {
        try {
            $currentPhase = 'WorkbookExport'
            Write-Host 'Exporting workbook...'
            $remediationExportMap = @{}
            $remediationProperty = $Context.PSObject.Properties['RemediationMap']
            if ($null -ne $remediationProperty -and $remediationProperty.Value -is [System.Collections.IDictionary]) {
                foreach ($entry in $remediationProperty.Value.GetEnumerator()) {
                    $remediationExportMap[[string]$entry.Key] = $entry.Value
                }
            }

            $workbookExportResult = & $workbookExport `
                -Findings $allFindings `
                -RemediationMap $remediationExportMap `
                -OutputPath $workbookOutputPath `
                -ScoreSummary $publishedScoreResult `
                -Context $Context
            $workbookExportResult = New-AssessmentWorkbookExportResult `
                -ExportMode ([string](Get-AssessmentObjectPropertyValue -Object $workbookExportResult -Name 'ExportMode')) `
                -WorkbookPath ([string](Get-AssessmentObjectPropertyValue -Object $workbookExportResult -Name 'WorkbookPath')) `
                -PrimaryPath ([string](Get-AssessmentObjectPropertyValue -Object $workbookExportResult -Name 'PrimaryPath')) `
                -FallbackDirectory ([string](Get-AssessmentObjectPropertyValue -Object $workbookExportResult -Name 'FallbackDirectory')) `
                -CreatedFiles @(ConvertTo-AssessmentObjectArray -InputObject (Get-AssessmentObjectPropertyValue -Object $workbookExportResult -Name 'CreatedFiles')) `
                -SummaryPath ([string](Get-AssessmentObjectPropertyValue -Object $workbookExportResult -Name 'SummaryPath')) `
                -DependencyAvailable ([bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $workbookExportResult -Name 'DependencyAvailable') -Default $false)) `
                -Succeeded ([bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $workbookExportResult -Name 'Succeeded') -Default $false)) `
                -FailureMessage ([string](Get-AssessmentObjectPropertyValue -Object $workbookExportResult -Name 'FailureMessage'))
        }
        catch {
            Add-AssessmentRunWarning -Collection $runWarnings -Message ("Workbook export failed unexpectedly: {0}" -f $_.Exception.Message)
            $workbookExportResult = New-AssessmentWorkbookExportResult -ExportMode 'Failed' -DependencyAvailable $false -Succeeded $false -FailureMessage $_.Exception.Message
        }
    }
    else {
        Add-AssessmentRunWarning -Collection $runWarnings -Message 'Export-AssessmentToWorkbook is not available. Workbook export was skipped.'
        $workbookExportResult = New-AssessmentWorkbookExportResult -ExportMode 'NotAvailable' -DependencyAvailable $false -Succeeded $false -FailureMessage 'Export-AssessmentToWorkbook is not available. Workbook export was skipped.'
    }

    $reportDownloadTarget = switch ($workbookExportResult.ExportMode) {
        'Workbook' { $workbookExportResult.WorkbookPath }
        'CsvFallback' { $workbookExportResult.SummaryPath }
        default { $null }
    }
    $reportDownloadLink = if ([string]::IsNullOrWhiteSpace([string]$reportDownloadTarget)) {
        ''
    }
    else {
        Get-RelativeOutputLink -BasePath $htmlOutputPath -TargetPath $reportDownloadTarget
    }

    $graphArtifactOutputPath = if ($RetainRuntimeArtifacts) { [string](Get-AssessmentObjectPropertyValue -Object (Get-AssessmentObjectPropertyValue -Object $graphResolved -Name 'Artifact') -Name 'OutputPath') } else { '' }
    $exoArtifactOutputPath = if ($RetainRuntimeArtifacts) { [string](Get-AssessmentObjectPropertyValue -Object (Get-AssessmentObjectPropertyValue -Object $exoResolved -Name 'Artifact') -Name 'OutputPath') } else { '' }
    $spoArtifactOutputPath = if ($RetainRuntimeArtifacts) { [string](Get-AssessmentObjectPropertyValue -Object (Get-AssessmentObjectPropertyValue -Object $spoResolved -Name 'Artifact') -Name 'OutputPath') } else { '' }
    $teamsArtifactOutputPath = if ($RetainRuntimeArtifacts) { [string](Get-AssessmentObjectPropertyValue -Object (Get-AssessmentObjectPropertyValue -Object $teamsResolved -Name 'Artifact') -Name 'OutputPath') } else { '' }

    $exoFindings = @($allFindings | Where-Object { [string]$_.Source -eq 'EXO' })
    $spoFindings = @($allFindings | Where-Object { [string]$_.Source -eq 'SPO' })
    $teamsFindings = @($allFindings | Where-Object { [string]$_.Source -eq 'Teams' })
    $manifestDefenderFindings = @($allFindings | Where-Object { [string]$_.Source -eq 'Defender' })

    $defenderEngineWorkload = if ($connectionResults.ExchangeOnline.Required) { 'ExchangeOnline' } else { 'Graph' }
    $defenderEngineChildResolution = if ($defenderEngineWorkload -eq 'ExchangeOnline') { $exoResolved } else { $graphResolved }
    $defenderEngineChildResult = if ($defenderEngineWorkload -eq 'ExchangeOnline') { $exoChild } else { $graphChild }
    $defenderEngineArtifactPath = if ($defenderEngineWorkload -eq 'ExchangeOnline') { $exoArtifactOutputPath } else { $graphArtifactOutputPath }
    $defenderEngineWarnings = @()
    if ($defenderEngineWorkload -eq 'ExchangeOnline') {
        $defenderEngineWarnings += @(Get-AssessmentChildDiagnosticMessages -ChildResult $exoChild)
    }
    else {
        $defenderEngineWarnings += @(Get-AssessmentChildDiagnosticMessages -ChildResult $graphChild)
    }
    if ($connectionResults.ExchangeOnline.Required -and $defenderEngineWorkload -eq 'Graph') {
        if ([bool]$connectionResults.ExchangeOnline.Connected) {
            $defenderEngineWarnings += 'Defender findings used the Graph fallback path after Exchange Online connected, so Exchange supplemental evidence remained only partially collected.'
        }
        else {
            $defenderEngineWarnings += 'Defender findings used the Graph-only fallback path because Exchange Online supplemental evidence was unavailable in this run.'
        }
    }

    $engineRunResults = @(
        New-AssessmentEngineResultRecord `
            -EngineName 'Exchange Online' `
            -Workload 'ExchangeOnline' `
            -Source 'EXO' `
            -Attempted ([bool](-not $SkipEXO -and $exoEngine)) `
            -DependencyReady ([bool]$connectionResults.Graph.Connected) `
            -Connected ([bool]$connectionResults.ExchangeOnline.Connected) `
            -ChildResult $exoChild `
            -Findings @($exoFindings) `
            -Failures (Get-AssessmentRelevantFailures -ChildResolution $exoResolved -ChildResult $exoChild -RelevantSources @('EXO') -RelevantEngines @('Exchange Online') -RelevantWorkloads @('Exchange Online')) `
            -Warnings @(Get-AssessmentChildDiagnosticMessages -ChildResult $exoChild) `
            -OutputArtifactPath $exoArtifactOutputPath
        New-AssessmentEngineResultRecord `
            -EngineName 'SharePoint Online' `
            -Workload 'SharePointOnline' `
            -Source 'SPO' `
            -Attempted ([bool](-not $SkipSPO -and $spoEngine)) `
            -DependencyReady ([bool]$connectionResults.Graph.Connected) `
            -Connected ([bool]$connectionResults.SharePointOnline.Connected) `
            -ChildResult $spoChild `
            -Findings @($spoFindings) `
            -Failures (Get-AssessmentRelevantFailures -ChildResolution $spoResolved -ChildResult $spoChild -RelevantSources @('SPO') -RelevantEngines @('SharePoint Online') -RelevantWorkloads @('SharePoint Online')) `
            -Warnings @(Get-AssessmentChildDiagnosticMessages -ChildResult $spoChild) `
            -OutputArtifactPath $spoArtifactOutputPath
        New-AssessmentEngineResultRecord `
            -EngineName 'Teams' `
            -Workload 'Teams' `
            -Source 'Teams' `
            -Attempted ([bool](-not $SkipTeams -and $teamsEngine)) `
            -DependencyReady ([bool]$connectionResults.Graph.Connected) `
            -Connected ([bool]$connectionResults.Teams.Connected) `
            -ChildResult $teamsChild `
            -Findings @($teamsFindings) `
            -Failures (Get-AssessmentRelevantFailures -ChildResolution $teamsResolved -ChildResult $teamsChild -RelevantSources @('Teams') -RelevantEngines @('Teams') -RelevantWorkloads @('Microsoft Teams', 'Teams')) `
            -Warnings @(Get-AssessmentChildDiagnosticMessages -ChildResult $teamsChild) `
            -OutputArtifactPath $teamsArtifactOutputPath
        New-AssessmentEngineResultRecord `
            -EngineName 'Defender for Office 365' `
            -Workload $defenderEngineWorkload `
            -Source 'Defender' `
            -Attempted ([bool](-not $SkipDefender -and $defenderEngine)) `
            -DependencyReady ([bool]($connectionResults.Graph.Connected -and ((-not $connectionResults.ExchangeOnline.Required) -or $connectionResults.ExchangeOnline.Connected -or @($graphDefenderFindings).Count -gt 0))) `
            -Connected ([bool]$connectionResults.Defender.Connected) `
            -ChildResult $defenderEngineChildResult `
            -Findings @($manifestDefenderFindings) `
            -Failures (Get-AssessmentRelevantFailures -ChildResolution $defenderEngineChildResolution -ChildResult $defenderEngineChildResult -RelevantSources @('Defender') -RelevantEngines @('Defender for Office 365', 'Exchange Online', 'Graph') -RelevantWorkloads @('Defender for Office 365', 'Exchange Online', 'Graph')) `
            -Warnings @($defenderEngineWarnings) `
            -OutputArtifactPath $defenderEngineArtifactPath
    )

    foreach ($engineResult in @($engineRunResults)) {
        Add-AssessmentListItems -Collection $runWarnings -Items (Get-AssessmentObjectPropertyValue -Object $engineResult -Name 'Warnings')
    }

    $engineExecutionFailureNames = @(
        foreach ($engineResult in @($engineRunResults)) {
            if ([bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $engineResult -Name 'ExecutionFailed') -Default $false)) {
                [string](Get-AssessmentObjectPropertyValue -Object $engineResult -Name 'EngineName')
            }
        }
    ) | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } | Sort-Object -Unique
    $enginePartialEvidenceNames = @(
        foreach ($engineResult in @($engineRunResults)) {
            if ([string](Get-AssessmentObjectPropertyValue -Object $engineResult -Name 'ChildProcessState') -eq 'CompletedWithCoverageGaps') {
                [string](Get-AssessmentObjectPropertyValue -Object $engineResult -Name 'EngineName')
            }
        }
    ) | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } | Sort-Object -Unique
    $engineManualReviewLimitedNames = @(
        foreach ($engineResult in @($engineRunResults)) {
            if ([bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $engineResult -Name 'ManualReviewLimited') -Default $false)) {
                [string](Get-AssessmentObjectPropertyValue -Object $engineResult -Name 'EngineName')
            }
        }
    ) | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } | Sort-Object -Unique
    $failedEngineNames = @(
        @($failedEngineNames) +
        @($engineExecutionFailureNames)
    ) | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } | Sort-Object -Unique
    $publishedScoreResult | Add-Member -NotePropertyName 'FailedEngines' -NotePropertyValue @($failedEngineNames) -Force
    $publishedScoreResult | Add-Member -NotePropertyName 'ExecutionFailureEngines' -NotePropertyValue @($engineExecutionFailureNames) -Force
    $publishedScoreResult | Add-Member -NotePropertyName 'PartialEvidenceEngines' -NotePropertyValue @($enginePartialEvidenceNames) -Force
    $publishedScoreResult | Add-Member -NotePropertyName 'ManualReviewLimitedEngines' -NotePropertyValue @($engineManualReviewLimitedNames) -Force

    $findingSummary = New-AssessmentFindingSummary -Findings @($allFindings)
    $readinessProfile = Get-AssessmentRunReadinessProfile `
        -RunStatus $runStatus `
        -DeliverableReady:$deliverableReady `
        -ScorePublishable:$scorePublishable `
        -ManualReviewLimitedEngines @($engineManualReviewLimitedNames) `
        -ManualReviewHeavyPillars @(Get-AssessmentStringArray -Items (Get-AssessmentObjectPropertyValue -Object $publishedScoreResult -Name 'ManualReviewHeavyPillars')) `
        -ManualReviewFindingCount ([int](Get-AssessmentObjectPropertyValue -Object $findingSummary -Name 'ManualReviewFindingCount')) `
        -TotalFindingCount ([int](Get-AssessmentObjectPropertyValue -Object $findingSummary -Name 'TotalFindings'))
    $publishedScoreResult | Add-Member -NotePropertyName 'ReadinessState' -NotePropertyValue ([string](Get-AssessmentObjectPropertyValue -Object $readinessProfile -Name 'ReadinessState')) -Force
    $publishedScoreResult | Add-Member -NotePropertyName 'ConsultantDraftReady' -NotePropertyValue ([bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $readinessProfile -Name 'ConsultantDraftReady') -Default $false)) -Force
    $publishedScoreResult | Add-Member -NotePropertyName 'ClientDeliverableReady' -NotePropertyValue ([bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $readinessProfile -Name 'ClientDeliverableReady') -Default $false)) -Force
    $publishedScoreResult | Add-Member -NotePropertyName 'ReadinessReasons' -NotePropertyValue @(Get-AssessmentStringArray -Items (Get-AssessmentObjectPropertyValue -Object $readinessProfile -Name 'ReadinessReasons')) -Force
    $reportPostureScore = New-AssessmentReportScoreState -PublishedScoreResult $publishedScoreResult -FindingSummary $findingSummary

    $htmlReport = Get-Command -Name 'New-M365HTMLReport' -ErrorAction SilentlyContinue
    $htmlAllowDelivery = [bool]($null -ne $htmlReport)
    $htmlExportResult = New-AssessmentHtmlExportResult `
        -Generated:$false `
        -OutputPath $htmlOutputPath `
        -AllowHtmlDelivery:$htmlAllowDelivery `
        -DeliverableReady:$deliverableReady `
        -RenderSucceeded:$false `
        -RenderFailed:$false `
        -WatermarkedAsDiagnostic:([bool](-not $deliverableReady -or -not $scorePublishable))
    $runManifest = New-AssessmentManifestState `
        -GeneratedAtUtc $runGeneratedAtUtc `
        -ExecutionMode $ExecutionMode `
        -RunStatus $runStatus `
        -DeliverableReady:$deliverableReady `
        -ScorePublishable:$scorePublishable `
        -Findings @($allFindings) `
        -EngineResults @($engineRunResults) `
        -WorkbookExportResult $workbookExportResult `
        -HtmlExportResult $htmlExportResult `
        -PublishedScoreResult $reportPostureScore `
        -RunWarnings @($runWarnings) `
        -RunErrors @($runErrors) `
        -RunFailures @($runFailures) `
        -CoverageFailures @($coverageFailures) `
        -FailedEngines @($failedEngineNames) `
        -ExecutionFailureEngines @($engineExecutionFailureNames) `
        -PartialEvidenceEngines @($enginePartialEvidenceNames) `
        -ManualReviewLimitedEngines @($engineManualReviewLimitedNames) `
        -AssessmentDependencies @($assessmentDependencies) `
        -RemediationContentLoaded ([bool]($remediationMap.Count -gt 0)) `
        -RuntimeScratchPath $runtimeScratchPath `
        -ChildProcessArtifactsRetained:$RetainRuntimeArtifacts `
        -ConnectionResults ([pscustomobject]$connectionResults)
    if ($htmlReport) {
        try {
            $currentPhase = 'HtmlRender'
            Write-Host 'Rendering HTML...'
            $htmlParameters = @{
                Context              = $Context
                Findings             = $allFindings
                OutputPath           = $htmlOutputPath
                PostureScore         = $reportPostureScore
                RunMetadata          = $runManifest
                JsonDownloadLink     = $jsonDownloadLink
                WorkbookDownloadLink = $reportDownloadLink
                WorkbookExportMode   = $workbookExportResult.ExportMode
                AllowHtmlDelivery    = [bool]$htmlAllowDelivery
                DeliverableReady     = [bool]$deliverableReady
                ScorePublishable     = [bool]$scorePublishable
            }
            Invoke-CompatibleAssessmentCommand -Name 'New-M365HTMLReport' -Parameters $htmlParameters | Out-Null
            $htmlGenerated = $true
            $htmlExportResult = New-AssessmentHtmlExportResult `
                -Generated:$true `
                -OutputPath $htmlOutputPath `
                -AllowHtmlDelivery:$htmlAllowDelivery `
                -DeliverableReady:$deliverableReady `
                -RenderSucceeded:$true `
                -RenderFailed:$false `
                -WatermarkedAsDiagnostic:([bool](-not $deliverableReady -or -not $scorePublishable))
        }
        catch {
            Add-AssessmentRunWarning -Collection $runWarnings -Message ("HTML export failed: {0}" -f $_.Exception.Message)
            $htmlExportResult = New-AssessmentHtmlExportResult `
                -Generated:$false `
                -OutputPath $htmlOutputPath `
                -AllowHtmlDelivery:$htmlAllowDelivery `
                -DeliverableReady:$deliverableReady `
                -RenderSucceeded:$false `
                -RenderFailed:$true `
                -FailureMessage $_.Exception.Message `
                -WatermarkedAsDiagnostic:([bool](-not $deliverableReady -or -not $scorePublishable))
        }
    }
    else {
        Add-AssessmentRunWarning -Collection $runWarnings -Message 'New-M365HTMLReport is not available. HTML export was skipped.'
        $htmlExportResult = New-AssessmentHtmlExportResult `
            -Generated:$false `
            -OutputPath $htmlOutputPath `
            -AllowHtmlDelivery:$false `
            -DeliverableReady:$deliverableReady `
            -RenderSucceeded:$false `
            -RenderFailed:$false `
            -FailureMessage 'New-M365HTMLReport is not available. HTML export was skipped.' `
            -WatermarkedAsDiagnostic:([bool](-not $deliverableReady -or -not $scorePublishable))
    }
    $runManifest = New-AssessmentManifestState `
        -GeneratedAtUtc $runGeneratedAtUtc `
        -ExecutionMode $ExecutionMode `
        -RunStatus $runStatus `
        -DeliverableReady:$deliverableReady `
        -ScorePublishable:$scorePublishable `
        -Findings @($allFindings) `
        -EngineResults @($engineRunResults) `
        -WorkbookExportResult $workbookExportResult `
        -HtmlExportResult $htmlExportResult `
        -PublishedScoreResult $reportPostureScore `
        -RunWarnings @($runWarnings) `
        -RunErrors @($runErrors) `
        -RunFailures @($runFailures) `
        -CoverageFailures @($coverageFailures) `
        -FailedEngines @($failedEngineNames) `
        -ExecutionFailureEngines @($engineExecutionFailureNames) `
        -PartialEvidenceEngines @($enginePartialEvidenceNames) `
        -ManualReviewLimitedEngines @($engineManualReviewLimitedNames) `
        -RemediationContentLoaded ([bool]($remediationMap.Count -gt 0)) `
        -RuntimeScratchPath $runtimeScratchPath `
        -ChildProcessArtifactsRetained:$RetainRuntimeArtifacts `
        -ConnectionResults ([pscustomobject]$connectionResults)

    $childArtifactManifest = if ($RetainRuntimeArtifacts) { @($childArtifacts) } else { @() }
    $rawOutput = [pscustomobject]@{
        SchemaVersion            = 4
        AssessmentBuildVersion   = $runManifest.AssessmentBuildVersion
        Preflight                = $preflight
        ChildProcessArtifacts    = @($childArtifactManifest)
        RunManifest              = $runManifest
        GeneratedAtUtc           = $runManifest.GeneratedAtUtc
        TenantId                 = $Context.TenantId
        TenantName               = $Context.TenantName
        PrimaryDomain            = $Context.TenantPrimaryDomain
        InitialDomain            = if ($Context.PSObject.Properties.Name -contains 'TenantInitialDomain') { $Context.TenantInitialDomain } else { '' }
        ConnectedModules         = $Context.ConnectedModules
        ExecutionMode            = $runManifest.ExecutionMode
        RunState                 = $runManifest
        RunStatus                = $runManifest.RunStatus
        ParentHost               = [string]$runManifest.ParentHost
        ParentPowerShellEdition  = [string]$runManifest.ParentPowerShellEdition
        ParentPowerShellVersion  = [string]$runManifest.ParentPowerShellVersion
        DeliverableReady         = [bool]$runManifest.DeliverableReady
        ReadinessState           = [string]$runManifest.ReadinessState
        ConsultantDraftReady     = [bool]$runManifest.ConsultantDraftReady
        ClientDeliverableReady   = [bool]$runManifest.ClientDeliverableReady
        ReadinessReasons         = @($runManifest.ReadinessReasons)
        ScorePublishable         = [bool]$runManifest.ScorePublishable
        CoverageState            = [string]$runManifest.CoverageState
        CoverageIncomplete       = [bool]$runManifest.CoverageIncomplete
        CoverageFailures         = @($runManifest.CoverageFailures)
        RunFailures              = @($runManifest.RunFailures)
        ConnectionResults        = $runManifest.ConnectionResults
        AssessmentDependencies   = @($runManifest.AssessmentDependencies)
        RunWarnings              = @($runManifest.RunWarnings)
        RunErrors                = @($runManifest.RunErrors)
        WorkbookExport           = $runManifest.WorkbookExportResult
        WorkbookExportResult     = $runManifest.WorkbookExportResult
        HtmlExportResult         = $runManifest.HtmlExportResult
        RemediationContentLoaded = [bool]$runManifest.RemediationContentLoaded
        HtmlReportGenerated      = [bool]$runManifest.HtmlReportGenerated
        PostureScore             = $reportPostureScore
        PillarScores             = @($reportPostureScore.PillarScores)
        CoverageWarnings         = @($reportPostureScore.CoverageWarnings)
        FailedEngines            = @($runManifest.FailedEngines)
        ManualReviewHeavyPillars = @($runManifest.ManualReviewHeavyPillars)
        ScoreWithheldReasons     = @($runManifest.ScoreWithheldReasons)
        EngineResults            = @($runManifest.EngineResults)
        FindingSummary           = $runManifest.FindingSummary
        Findings                 = @($allFindings)
    }

    Write-Host 'Writing JSON...'
    $currentPhase = 'JsonWrite'
    Write-AssessmentRawOutput -RawOutput $rawOutput -Path $rawOutputPath

    if ($OpenReport -and [bool]$runManifest.HtmlReportGenerated -and (Test-Path -Path $htmlOutputPath -PathType Leaf)) {
        Invoke-Item -Path $htmlOutputPath
    }

    $finalOutput = [pscustomobject]@{
        AssessmentBuildVersion    = $runManifest.AssessmentBuildVersion
        TenantId                  = $Context.TenantId
        TenantName                = $Context.TenantName
        RawOutputPath             = $rawOutputPath
        HtmlOutputPath            = [string](Get-AssessmentObjectPropertyValue -Object $runManifest.HtmlExportResult -Name 'OutputPath')
        WorkbookOutputPath        = [string](Get-AssessmentObjectPropertyValue -Object $runManifest.WorkbookExportResult -Name 'WorkbookPath')
        WorkbookExportMode        = [string]$runManifest.WorkbookExportMode
        CsvFallbackDirectory      = [string](Get-AssessmentObjectPropertyValue -Object $runManifest.WorkbookExportResult -Name 'FallbackDirectory')
        RuntimeScratchPath        = [string]$runManifest.RuntimeScratchPath
        RuntimeArtifactsRetained  = [bool]$runManifest.ChildProcessArtifactsRetained
        FindingCount              = [int](Get-AssessmentObjectPropertyValue -Object $runManifest.FindingSummary -Name 'TotalFindings')
        ExecutionMode             = [string]$runManifest.ExecutionMode
        RunStatus                 = [string]$runManifest.RunStatus
        ParentHost                = [string]$runManifest.ParentHost
        ParentPowerShellEdition   = [string]$runManifest.ParentPowerShellEdition
        ParentPowerShellVersion   = [string]$runManifest.ParentPowerShellVersion
        DeliverableReady          = [bool]$runManifest.DeliverableReady
        ReadinessState            = [string]$runManifest.ReadinessState
        ConsultantDraftReady      = [bool]$runManifest.ConsultantDraftReady
        ClientDeliverableReady    = [bool]$runManifest.ClientDeliverableReady
        ReadinessReasons          = @($runManifest.ReadinessReasons)
        ScorePublishable          = [bool]$runManifest.ScorePublishable
        CoverageIncomplete        = [bool]$runManifest.CoverageIncomplete
        FailedEngines             = @($runManifest.FailedEngines)
        CoverageFailures          = @($runManifest.CoverageFailures)
        ConnectionResults         = $runManifest.ConnectionResults
        AssessmentDependencies    = @($runManifest.AssessmentDependencies)
        RunWarnings               = @($runManifest.RunWarnings)
        RunErrors                 = @($runManifest.RunErrors)
        ScoreWithheldReasons      = @($runManifest.ScoreWithheldReasons)
        EngineResults             = @($runManifest.EngineResults)
        FindingSummary            = $runManifest.FindingSummary
        ExchangeOnlineConnected   = [bool]$connectionResults.ExchangeOnline.Connected
        SharePointOnlineConnected = [bool]$connectionResults.SharePointOnline.Connected
        MicrosoftTeamsConnected   = [bool]$connectionResults.MicrosoftTeams.Connected
        TeamsConnected            = [bool]$connectionResults.Teams.Connected
        DefenderConnected         = [bool]$connectionResults.Defender.Connected
    }
}
catch {
    $executionFailure = New-AssessmentFailureRecord `
        -FailureType 'ExecutionFailure' `
        -Stage $currentPhase `
        -Workload 'Assessment Orchestration' `
        -Message $_.Exception.Message `
        -ErrorRecord $_
    [void]$runFailures.Add($executionFailure)
    Add-AssessmentRunError -Collection $runErrors -Message ("Assessment execution failed during {0}: {1}" -f $currentPhase, $_.Exception.Message)

    $runStatus = 'FailedExecution'
    $deliverableReady = $false
    $scorePublishable = $false
    $coverageGapDetected = $true

    $failedEngineNames = @(
        foreach ($failure in @($coverageFailures)) {
            if (-not [string]::IsNullOrWhiteSpace([string]$failure.EngineName)) {
                [string]$failure.EngineName
            }
            elseif (-not [string]::IsNullOrWhiteSpace([string]$failure.Workload)) {
                [string]$failure.Workload
            }
        }
    ) | Sort-Object -Unique
    $coverageWarningTexts = @(
        foreach ($failure in @($coverageFailures)) {
            if (-not [string]::IsNullOrWhiteSpace([string]$failure.Message)) {
                "Coverage failure [$([string]$failure.Workload)]: $([string]$failure.Message)"
            }
        }
    ) | Sort-Object -Unique

    $failureScoreSummary = [pscustomobject]@{
        OverallScore              = $null
        Earned                    = 0
        Possible                  = 0
        ScorePublishable          = $false
        ScoreWithheldReasons      = @('Assessment execution failed before a publishable score could be produced.')
        ScoringMode               = $ExecutionMode
        RunStatus                 = 'FailedExecution'
        PillarScores              = @()
        CoverageFailures          = @($coverageFailures)
        CoverageIncomplete        = $true
        CoverageWarnings          = @($coverageWarningTexts)
        FailedEngines             = @($failedEngineNames)
        ManualReviewHeavyPillars  = @()
        CoverageState             = 'Failed'
        ScoredFindingCount        = 0
        AdvisoryFindingCount      = 0
        ManualReviewFindingCount  = 0
        CoverageFindingCount      = 0
        InformationalFindingCount = 0
    }
    $failureFindingSummary = New-AssessmentFindingSummary -Findings @($allFindings)
    $failureReadinessProfile = Get-AssessmentRunReadinessProfile `
        -RunStatus 'FailedExecution' `
        -DeliverableReady:$false `
        -ScorePublishable:$false `
        -ManualReviewLimitedEngines @($engineManualReviewLimitedNames) `
        -ManualReviewHeavyPillars @() `
        -ManualReviewFindingCount ([int](Get-AssessmentObjectPropertyValue -Object $failureFindingSummary -Name 'ManualReviewFindingCount')) `
        -TotalFindingCount ([int](Get-AssessmentObjectPropertyValue -Object $failureFindingSummary -Name 'TotalFindings'))
    $failureScoreSummary | Add-Member -NotePropertyName 'ReadinessState' -NotePropertyValue ([string](Get-AssessmentObjectPropertyValue -Object $failureReadinessProfile -Name 'ReadinessState')) -Force
    $failureScoreSummary | Add-Member -NotePropertyName 'ConsultantDraftReady' -NotePropertyValue ([bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $failureReadinessProfile -Name 'ConsultantDraftReady') -Default $false)) -Force
    $failureScoreSummary | Add-Member -NotePropertyName 'ClientDeliverableReady' -NotePropertyValue ([bool](ConvertTo-AssessmentBooleanFlag -Value (Get-AssessmentObjectPropertyValue -Object $failureReadinessProfile -Name 'ClientDeliverableReady') -Default $false)) -Force
    $failureScoreSummary | Add-Member -NotePropertyName 'ReadinessReasons' -NotePropertyValue @(Get-AssessmentStringArray -Items (Get-AssessmentObjectPropertyValue -Object $failureReadinessProfile -Name 'ReadinessReasons')) -Force
    $reportPostureScore = New-AssessmentReportScoreState -PublishedScoreResult $failureScoreSummary -FindingSummary $failureFindingSummary
    $htmlExportResult = New-AssessmentHtmlExportResult `
        -Generated:$false `
        -OutputPath $htmlOutputPath `
        -AllowHtmlDelivery:$false `
        -DeliverableReady:$false `
        -RenderSucceeded:$false `
        -RenderFailed:$false `
        -FailureMessage 'Assessment execution failed before HTML could be produced.' `
        -WatermarkedAsDiagnostic:$true
    $runManifest = New-AssessmentManifestState `
        -GeneratedAtUtc $runGeneratedAtUtc `
        -ExecutionMode $ExecutionMode `
        -RunStatus $runStatus `
        -DeliverableReady:$deliverableReady `
        -ScorePublishable:$scorePublishable `
        -Findings @($allFindings) `
        -EngineResults @($engineRunResults) `
        -WorkbookExportResult $workbookExportResult `
        -HtmlExportResult $htmlExportResult `
        -PublishedScoreResult $reportPostureScore `
        -RunWarnings @($runWarnings) `
        -RunErrors @($runErrors) `
        -RunFailures @($runFailures) `
        -CoverageFailures @($coverageFailures) `
        -FailedEngines @($failedEngineNames) `
        -ExecutionFailureEngines @($engineExecutionFailureNames) `
        -PartialEvidenceEngines @($enginePartialEvidenceNames) `
        -ManualReviewLimitedEngines @($engineManualReviewLimitedNames) `
        -AssessmentDependencies @($assessmentDependencies) `
        -RemediationContentLoaded ([bool]($remediationMap.Count -gt 0)) `
        -RuntimeScratchPath $runtimeScratchPath `
        -ChildProcessArtifactsRetained:$RetainRuntimeArtifacts `
        -ConnectionResults ([pscustomobject]$connectionResults)

    $rawOutput = [pscustomobject]@{
        SchemaVersion            = 4
        AssessmentBuildVersion   = $runManifest.AssessmentBuildVersion
        Preflight                = $preflight
        ChildProcessArtifacts    = $(if ($RetainRuntimeArtifacts) { @($childArtifacts) } else { @() })
        RunManifest              = $runManifest
        GeneratedAtUtc           = $runManifest.GeneratedAtUtc
        TenantId                 = if ($Context) { $Context.TenantId } else { $TenantId }
        TenantName               = if ($Context) { $Context.TenantName } else { $tenantName }
        PrimaryDomain            = if ($Context) { $Context.TenantPrimaryDomain } else { $primaryDomain }
        InitialDomain            = if ($Context -and $Context.PSObject.Properties.Name -contains 'TenantInitialDomain') { $Context.TenantInitialDomain } else { $initialDomain }
        ConnectedModules         = if ($Context) {
            $Context.ConnectedModules
        }
        else {
            [ordered]@{
                Graph            = [bool]$connectionResults.Graph.Connected
                ExchangeOnline   = [bool]$connectionResults.ExchangeOnline.Connected
                SharePointOnline = [bool]$connectionResults.SharePointOnline.Connected
                MicrosoftTeams   = [bool]$connectionResults.MicrosoftTeams.Connected
            }
        }
        ExecutionMode            = $runManifest.ExecutionMode
        RunState                 = $runManifest
        RunStatus                = $runManifest.RunStatus
        ParentHost               = [string]$runManifest.ParentHost
        ParentPowerShellEdition  = [string]$runManifest.ParentPowerShellEdition
        ParentPowerShellVersion  = [string]$runManifest.ParentPowerShellVersion
        DeliverableReady         = [bool]$runManifest.DeliverableReady
        ReadinessState           = [string]$runManifest.ReadinessState
        ConsultantDraftReady     = [bool]$runManifest.ConsultantDraftReady
        ClientDeliverableReady   = [bool]$runManifest.ClientDeliverableReady
        ReadinessReasons         = @($runManifest.ReadinessReasons)
        ScorePublishable         = [bool]$runManifest.ScorePublishable
        CoverageState            = [string]$runManifest.CoverageState
        CoverageFailures         = @($runManifest.CoverageFailures)
        RunFailures              = @($runManifest.RunFailures)
        ConnectionResults        = $runManifest.ConnectionResults
        AssessmentDependencies   = @($runManifest.AssessmentDependencies)
        RunWarnings              = @($runManifest.RunWarnings)
        RunErrors                = @($runManifest.RunErrors)
        WorkbookExport           = $runManifest.WorkbookExportResult
        WorkbookExportResult     = $runManifest.WorkbookExportResult
        HtmlExportResult         = $runManifest.HtmlExportResult
        RemediationContentLoaded = [bool]$runManifest.RemediationContentLoaded
        HtmlReportGenerated      = [bool]$runManifest.HtmlReportGenerated
        PostureScore             = $reportPostureScore
        PillarScores             = @($reportPostureScore.PillarScores)
        CoverageIncomplete       = [bool]$runManifest.CoverageIncomplete
        CoverageWarnings         = @($reportPostureScore.CoverageWarnings)
        FailedEngines            = @($runManifest.FailedEngines)
        ManualReviewHeavyPillars = @($runManifest.ManualReviewHeavyPillars)
        ScoreWithheldReasons     = @($runManifest.ScoreWithheldReasons)
        EngineResults            = @($runManifest.EngineResults)
        FindingSummary           = $runManifest.FindingSummary
        Findings                 = @($allFindings)
    }

    try {
        Write-Host 'Writing JSON...'
        Write-AssessmentRawOutput -RawOutput $rawOutput -Path $rawOutputPath
    }
    catch {
        Add-AssessmentRunError -Collection $runErrors -Message ("Raw JSON write failed: {0}" -f $_.Exception.Message)
    }

    $finalOutput = [pscustomobject]@{
        AssessmentBuildVersion    = $runManifest.AssessmentBuildVersion
        TenantId                  = if ($Context) { $Context.TenantId } else { $TenantId }
        TenantName                = if ($Context) { $Context.TenantName } else { $tenantName }
        InitialDomain             = if ($Context -and $Context.PSObject.Properties.Name -contains 'TenantInitialDomain') { $Context.TenantInitialDomain } else { $initialDomain }
        RawOutputPath             = $rawOutputPath
        HtmlOutputPath            = [string](Get-AssessmentObjectPropertyValue -Object $runManifest.HtmlExportResult -Name 'OutputPath')
        WorkbookOutputPath        = [string](Get-AssessmentObjectPropertyValue -Object $runManifest.WorkbookExportResult -Name 'WorkbookPath')
        WorkbookExportMode        = [string]$runManifest.WorkbookExportMode
        CsvFallbackDirectory      = [string](Get-AssessmentObjectPropertyValue -Object $runManifest.WorkbookExportResult -Name 'FallbackDirectory')
        RuntimeScratchPath        = [string]$runManifest.RuntimeScratchPath
        RuntimeArtifactsRetained  = [bool]$runManifest.ChildProcessArtifactsRetained
        FindingCount              = [int](Get-AssessmentObjectPropertyValue -Object $runManifest.FindingSummary -Name 'TotalFindings')
        ExecutionMode             = [string]$runManifest.ExecutionMode
        RunStatus                 = [string]$runManifest.RunStatus
        ParentHost                = [string]$runManifest.ParentHost
        ParentPowerShellEdition   = [string]$runManifest.ParentPowerShellEdition
        ParentPowerShellVersion   = [string]$runManifest.ParentPowerShellVersion
        DeliverableReady          = [bool]$runManifest.DeliverableReady
        ReadinessState            = [string]$runManifest.ReadinessState
        ConsultantDraftReady      = [bool]$runManifest.ConsultantDraftReady
        ClientDeliverableReady    = [bool]$runManifest.ClientDeliverableReady
        ReadinessReasons          = @($runManifest.ReadinessReasons)
        ScorePublishable          = [bool]$runManifest.ScorePublishable
        CoverageIncomplete        = [bool]$runManifest.CoverageIncomplete
        FailedEngines             = @($runManifest.FailedEngines)
        CoverageFailures          = @($runManifest.CoverageFailures)
        ConnectionResults         = $runManifest.ConnectionResults
        AssessmentDependencies    = @($runManifest.AssessmentDependencies)
        RunWarnings               = @($runManifest.RunWarnings)
        RunErrors                 = @($runManifest.RunErrors)
        ScoreWithheldReasons      = @($runManifest.ScoreWithheldReasons)
        EngineResults             = @($runManifest.EngineResults)
        FindingSummary            = $runManifest.FindingSummary
        ExchangeOnlineConnected   = [bool]$connectionResults.ExchangeOnline.Connected
        SharePointOnlineConnected = [bool]$connectionResults.SharePointOnline.Connected
        MicrosoftTeamsConnected   = [bool]$connectionResults.MicrosoftTeams.Connected
        TeamsConnected            = [bool]$connectionResults.Teams.Connected
        DefenderConnected         = [bool]$connectionResults.Defender.Connected
    }
}
finally {
    if ($PSCmdlet.ParameterSetName -eq 'Run' -and -not $RetainRuntimeArtifacts -and -not [string]::IsNullOrWhiteSpace($runtimeScratchPath) -and (Test-Path -Path $runtimeScratchPath)) {
        try {
            Remove-Item -LiteralPath $runtimeScratchPath -Recurse -Force -ErrorAction Stop
        }
        catch {
        }
    }
    # Process isolation is the cleanup boundary for workload modules.
}

$finalOutput
