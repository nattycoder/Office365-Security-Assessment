Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

BeforeAll {
$repoRoot = Split-Path -Parent $PSScriptRoot
$artifactsRoot = Join-Path $PSScriptRoot '_artifacts'

if (-not (Test-Path -LiteralPath $artifactsRoot)) {
    New-Item -Path $artifactsRoot -ItemType Directory -Force | Out-Null
}

Import-Module (Join-Path $repoRoot 'Core\Internal-Functions.psm1') -Force
Import-Module (Join-Path $repoRoot 'Core\M365-Inventory-Collector.psm1') -Force
Import-Module (Join-Path $repoRoot 'Reporting\New-M365HTMLReport.psm1') -Force
. (Join-Path $repoRoot 'Engines\EXO-Check.ps1')
. (Join-Path $repoRoot 'Engines\Defender-Check.ps1')
. (Join-Path $repoRoot 'Engines\SPO-Check.ps1')
. (Join-Path $repoRoot 'Engines\Teams-Check.ps1')

function New-TestRemediationEntry {
    param(
        [Parameter(Mandatory)][string]$Title,
        [int]$ScoreWeight = 5,
        [string]$ZeroTrustPillar = 'Network',
        [string]$ZeroTrustPrinciple = 'Verify Explicitly'
    )

    [pscustomobject]@{
        title           = $Title
        what            = "$Title remediation"
        why             = "$Title matters"
        how             = @('Step 1')
        validate        = @('Validation step')
        references      = @('https://learn.microsoft.com/')
        ownerHint       = 'Security Team'
        zeroTrustPillar = $ZeroTrustPillar
        ztPrinciple     = $ZeroTrustPrinciple
        scoreWeight     = $ScoreWeight
    }
}

function New-TestRemediationMap {
    $map = @{}
    foreach ($entry in @(
            @{ Key = 'EXO-001'; Title = 'EXO-001 remediation'; Pillar = 'Network'; Principle = 'Assume Breach'; Weight = 8 },
            @{ Key = 'EXO-022'; Title = 'EXO-022 remediation'; Pillar = 'Network'; Principle = 'Use Least Privilege'; Weight = 7 },
            @{ Key = 'TEST-001'; Title = 'TEST-001 remediation'; Pillar = 'Network'; Principle = 'Verify Explicitly'; Weight = 10 },
            @{ Key = 'TEST-002'; Title = 'TEST-002 remediation'; Pillar = 'Network'; Principle = 'Verify Explicitly'; Weight = 10 },
            @{ Key = 'TEST-003'; Title = 'TEST-003 remediation'; Pillar = 'Network'; Principle = 'Verify Explicitly'; Weight = 10 }
        )) {
        $map[$entry.Key] = New-TestRemediationEntry -Title $entry.Title -ScoreWeight $entry.Weight -ZeroTrustPillar $entry.Pillar -ZeroTrustPrinciple $entry.Principle
    }

    return $map
}

function New-TestContext {
    param(
        [hashtable]$RemediationMap,
        [hashtable]$ConnectedModules,
        [hashtable]$Cache
    )

    [pscustomobject]@{
        TenantId            = '11111111-1111-1111-1111-111111111111'
        TenantName          = 'Contoso'
        TenantPrimaryDomain = 'contoso.com'
        TenantInitialDomain = 'contoso.onmicrosoft.com'
        CreatedAtUtc        = '2026-03-26T12:00:00Z'
        ExecutionMode       = 'Strict'
        ConnectedModules    = if ($ConnectedModules) { [pscustomobject]$ConnectedModules } else { [pscustomobject]@{} }
        FeatureFlags        = [pscustomobject]@{
            SupportsPimPolicies   = $true
            SupportsAccessReviews = $true
        }
        Cache               = if ($Cache) { $Cache } else { @{} }
        RemediationMap      = if ($RemediationMap) { $RemediationMap } else { @{} }
    }
}

function Import-InvokeHelperFunction {
    param(
        [Parameter(Mandatory)][string]$FunctionName
    )

    $tokens = $null
    $errors = $null
    $invokePath = Join-Path $repoRoot 'Invoke-M365Assessment.ps1'
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($invokePath, [ref]$tokens, [ref]$errors)
    if (@($errors).Count -gt 0) {
        throw ("Invoke-M365Assessment.ps1 did not parse cleanly: {0}" -f ((@($errors) | ForEach-Object { $_.Message }) -join '; '))
    }

    $functionAst = $ast.Find({
            param($node)
            $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $node.Name -eq $FunctionName
        }, $true)

    if ($null -eq $functionAst) {
        throw ("Could not locate helper function '{0}' in Invoke-M365Assessment.ps1." -f $FunctionName)
    }

    $functionText = $functionAst.Extent.Text -replace ("function\s+{0}\b" -f [regex]::Escape($FunctionName)), ("function global:{0}" -f $FunctionName)
    Invoke-Expression $functionText
}
}

Describe 'Assessment finding contract and scoring' {
    It 'validates the normalized finding contract' {
        $finding = Set-AssessmentFindingMetadata `
            -Finding (New-AssessmentFinding `
                -Id 'TEST-001' `
                -Title 'Scored control' `
                -Severity 'High' `
                -Status 'Passed' `
                -Evidence ([pscustomobject]@{}) `
                -WhyItMatters 'Important' `
                -RemediationKey 'TEST-001' `
                -Category 'Conditional Access' `
                -Source 'EXO' `
                -ZeroTrustPillar 'Network' `
                -ZeroTrustPrinciple 'Verify Explicitly' `
                -ScoreWeight 10) `
            -Metadata (New-AssessmentEvidenceMetadata -EvidenceQuality 'DirectConfiguration' -SourceApis @('v1.0/test'))

        { Test-FindingContract -Findings @($finding) } | Should -Not -Throw
        $finding.SchemaVersion | Should -Be 2
        $finding.ScoreEligibility | Should -Be 'Scored'
        $finding.CoverageState | Should -Be 'Assessed'
    }

    It 'rejects malformed findings before export' {
        $finding = Set-AssessmentFindingMetadata `
            -Finding (New-AssessmentFinding -Id 'TEST-001' -Title 'Malformed control' -Severity 'High' -Status 'Passed' -Evidence ([pscustomobject]@{}) -WhyItMatters 'Important' -RemediationKey 'TEST-001' -Category 'Conditional Access' -Source 'EXO' -ZeroTrustPillar 'Network' -ZeroTrustPrinciple 'Verify Explicitly' -ScoreWeight 10) `
            -Metadata (New-AssessmentEvidenceMetadata -EvidenceQuality 'DirectConfiguration')

        [void]$finding.PSObject.Properties.Remove('EvidenceState')

        { Test-FindingContract -Findings @($finding) } | Should -Throw
    }

    It 'does not award score credit to review, advisory, or manual-review findings' {
        $scoredReview = Set-AssessmentFindingMetadata `
            -Finding (New-AssessmentFinding -Id 'TEST-001' -Title 'Review control' -Severity 'High' -Status 'Review' -Evidence ([pscustomobject]@{}) -WhyItMatters 'Important' -RemediationKey 'TEST-001' -Source 'EXO' -ZeroTrustPillar 'Network' -ZeroTrustPrinciple 'Verify Explicitly' -ScoreWeight 10) `
            -Metadata (New-AssessmentEvidenceMetadata -EvidenceQuality 'DirectConfiguration')
        $manualReview = Set-AssessmentFindingMetadata `
            -Finding (New-AssessmentFinding -Id 'TEST-002' -Title 'Manual review signal' -Severity 'Medium' -Status 'Review' -Evidence ([pscustomobject]@{}) -WhyItMatters 'Important' -RemediationKey 'TEST-002' -Source 'EXO' -ZeroTrustPillar 'Network' -ZeroTrustPrinciple 'Verify Explicitly' -ScoreWeight 10) `
            -Metadata (New-AssessmentEvidenceMetadata -EvidenceQuality 'ManualReview' -ManualReviewRequired $true)
        $advisory = Set-AssessmentFindingMetadata `
            -Finding (New-AssessmentFinding -Id 'TEST-003' -Title 'Advisory signal' -Severity 'Low' -Status 'Passed' -Evidence ([pscustomobject]@{}) -WhyItMatters 'Important' -RemediationKey 'TEST-003' -Source 'EXO' -ZeroTrustPillar 'Network' -ZeroTrustPrinciple 'Verify Explicitly' -ScoreWeight 5) `
            -Metadata (New-AssessmentEvidenceMetadata -EvidenceQuality 'AdvisorySignal' -ScoreEligibility 'Advisory')

        $score = Get-PostureScore -Findings @($scoredReview, $manualReview, $advisory) -ScoringPolicy ([pscustomobject]@{ ScoringMode = 'BestEffort' })

        $score.Earned | Should -Be 0
        $score.Possible | Should -Be 10
        $score.ScoredFindingCount | Should -Be 1
        $score.ManualReviewFindingCount | Should -Be 1
        $score.AdvisoryFindingCount | Should -Be 1
        $score.OverallScore | Should -Be 0
    }

    It 'withholds score publication in strict mode when mandatory coverage-blocking findings are present' {
        $passed = Set-AssessmentFindingMetadata `
            -Finding (New-AssessmentFinding -Id 'TEST-001' -Title 'Direct control' -Severity 'High' -Status 'Passed' -Evidence ([pscustomobject]@{}) -WhyItMatters 'Important' -RemediationKey 'TEST-001' -Source 'EXO' -ZeroTrustPillar 'Network' -ZeroTrustPrinciple 'Verify Explicitly' -ScoreWeight 10) `
            -Metadata (New-AssessmentEvidenceMetadata -EvidenceQuality 'DirectConfiguration')
        $coverageOnly = Set-AssessmentFindingMetadata `
            -Finding (New-AssessmentFinding -Id 'TEST-002' -Title 'Coverage gap' -Severity 'Medium' -Status 'Error' -Evidence ([pscustomobject]@{}) -WhyItMatters 'Important' -RemediationKey 'TEST-002' -Source 'EXO' -ZeroTrustPillar 'Network' -ZeroTrustPrinciple 'Verify Explicitly' -ScoreWeight 0) `
            -Metadata (New-AssessmentEvidenceMetadata -EvidenceQuality 'IncompleteEvidence' -IncompleteEvidence $true -CoverageFailures @([pscustomobject]@{ Reason = 'Collector failed' }))

        $score = Get-PostureScore -Findings @($passed, $coverageOnly) -ScoringPolicy ([pscustomobject]@{ ScoringMode = 'Strict' })

        $score.ScorePublishable | Should -Be $false
        $score.CoverageFindingCount | Should -Be 1
        $score.CoverageBlockingFindingCount | Should -Be 1
        $score.ScoreWithheldReasons | Should -Match 'Mandatory coverage-blocking findings present'
    }

    It 'does not withhold score publication for non-blocking coverage-only findings' {
        $passed = Set-AssessmentFindingMetadata `
            -Finding (New-AssessmentFinding -Id 'TEST-001' -Title 'Direct control' -Severity 'High' -Status 'Passed' -Evidence ([pscustomobject]@{}) -WhyItMatters 'Important' -RemediationKey 'TEST-001' -Source 'EXO' -ZeroTrustPillar 'Network' -ZeroTrustPrinciple 'Verify Explicitly' -ScoreWeight 10) `
            -Metadata (New-AssessmentEvidenceMetadata -EvidenceQuality 'DirectConfiguration')
        $coverageOnly = Set-AssessmentFindingMetadata `
            -Finding (New-AssessmentFinding -Id 'EXO-018' -Title 'Manual validation boundary' -Severity 'Medium' -Status 'Error' -Evidence ([pscustomobject]@{}) -WhyItMatters 'Important' -RemediationKey 'TEST-002' -Source 'EXO' -ZeroTrustPillar 'Network' -ZeroTrustPrinciple 'Verify Explicitly' -ScoreWeight 0) `
            -Metadata (New-AssessmentEvidenceMetadata -EvidenceQuality 'IncompleteEvidence' -IncompleteEvidence $true -CoverageFailures @([pscustomobject]@{ Reason = 'Role missing' }))

        $score = Get-PostureScore -Findings @($passed, $coverageOnly) -ScoringPolicy ([pscustomobject]@{ ScoringMode = 'Strict' })

        $score.CoverageIncomplete | Should -Be $true
        $score.CoverageFindingCount | Should -Be 1
        $score.CoverageBlockingFindingCount | Should -Be 0
        $score.ScorePublishable | Should -Be $true
    }
}

Describe 'Engine smoke tests using cached evidence' {
    BeforeAll {
        $script:engineSmokeRemediationMap = New-TestRemediationMap
    }

    It 'produces a scored EXO direct finding from cached evidence' {
        $exoContext = New-TestContext -RemediationMap $script:engineSmokeRemediationMap -ConnectedModules @{
            ExchangeOnline = $true
        } -Cache @{
            EXOEvidence = [pscustomobject]@{
                EXOCollected               = $true
                AntiPhishCollected         = $false
                ContentFilterCollected     = $false
                SafeLinksCollected         = $false
                SafeAttachmentsCollected   = $false
                DkimCollected              = $false
                OrgConfigCollected         = $true
                AuthPoliciesCollected      = $false
                RemoteDomainsCollected     = $false
                InboundConnectorsCollected = $false
                AdminAuditCollected        = $false
                TransportConfigCollected   = $false
                TransportRulesCollected    = $false
                OutboundSpamCollected      = $false
                QuarantineCollected        = $false
                MailSecGroupsCollected     = $false
                AllUsersCollected          = $false
                CollectionWarnings         = @()
                OrgConfig                  = [pscustomobject]@{
                    SmtpClientAuthenticationDisabled = $true
                }
                CollectionCompletedAtUtc   = '2026-03-26T12:00:00Z'
            }
        }

        $findings = @(Invoke-EXOCheck -Context $exoContext)
        { Test-FindingContract -Findings $findings } | Should -Not -Throw

        $smtpFinding = @($findings | Where-Object { $_.Id -eq 'EXO-022' })[0]
        $smtpFinding.Status | Should -Be 'Passed'
        $smtpFinding.ScoreEligibility | Should -Be 'Scored'
        $smtpFinding.EvidenceQuality | Should -Be 'DirectConfiguration'
    }

}

Describe 'Workbook export and HTML diagnostic rendering' {
    BeforeAll {
        $script:reportingRemediationMap = New-TestRemediationMap
        $script:directFinding = Set-AssessmentFindingMetadata `
            -Finding (New-AssessmentFinding -Id 'TEST-001' -Title 'Direct control' -Severity 'High' -Status 'Passed' -Evidence ([pscustomobject]@{}) -WhyItMatters 'Important' -RemediationKey 'TEST-001' -Source 'EXO' -Category 'Conditional Access' -ZeroTrustPillar 'Network' -ZeroTrustPrinciple 'Verify Explicitly' -ScoreWeight 10) `
            -Metadata (New-AssessmentEvidenceMetadata -EvidenceQuality 'DirectConfiguration' -SourceApis @('v1.0/test'))
        $script:manualFinding = Set-AssessmentFindingMetadata `
            -Finding (New-AssessmentFinding -Id 'TEST-002' -Title 'Manual review signal' -Severity 'Medium' -Status 'Review' -Evidence ([pscustomobject]@{}) -WhyItMatters 'Important' -RemediationKey 'TEST-002' -Source 'EXO' -Category 'Authentication Methods' -ZeroTrustPillar 'Network' -ZeroTrustPrinciple 'Verify Explicitly' -ScoreWeight 6) `
            -Metadata (New-AssessmentEvidenceMetadata -EvidenceQuality 'ManualReview' -ManualReviewRequired $true -ManualReviewNote 'Validate exclusions and business justification.')
        $script:coverageFinding = Set-AssessmentFindingMetadata `
            -Finding (New-AssessmentFinding -Id 'TEST-003' -Title 'Coverage failure' -Severity 'Medium' -Status 'Error' -Evidence ([pscustomobject]@{}) -WhyItMatters 'Important' -RemediationKey 'TEST-003' -Source 'EXO' -Category 'Conditional Access' -ZeroTrustPillar 'Network' -ZeroTrustPrinciple 'Verify Explicitly' -ScoreWeight 0) `
            -Metadata (New-AssessmentEvidenceMetadata -EvidenceQuality 'IncompleteEvidence' -IncompleteEvidence $true -CoverageFailures @('Graph child did not return data'))
    }

    It 'returns a stable workbook export result even when ImportExcel is unavailable' {
        $workbookPath = Join-Path $artifactsRoot 'assessment.xlsx'
        if (Test-Path -LiteralPath $workbookPath) {
            Remove-Item -LiteralPath $workbookPath -Force -ErrorAction SilentlyContinue
        }

        $score = Get-PostureScore -Findings @($script:directFinding, $script:manualFinding, $script:coverageFinding) -ScoringPolicy ([pscustomobject]@{ ScoringMode = 'Strict' })
        $context = New-TestContext -RemediationMap $script:reportingRemediationMap
        $export = Export-AssessmentToWorkbook -Findings @($script:directFinding, $script:manualFinding, $script:coverageFinding) -RemediationMap $script:reportingRemediationMap -OutputPath $workbookPath -ScoreSummary $score -Context $context

        (@($export.PSObject.Properties.Name) -contains 'ExportMode') | Should -Be $true
        (@($export.PSObject.Properties.Name) -contains 'PrimaryPath') | Should -Be $true
        (@($export.PSObject.Properties.Name) -contains 'CreatedFiles') | Should -Be $true
        $export.ExportMode | Should -Match 'Workbook|CsvFallback'
        Test-Path -LiteralPath $export.PrimaryPath | Should -Be $true
    }

    It 'renders withheld-score non-deliverable HTML without crashing' {
        $htmlPath = Join-Path $artifactsRoot 'diagnostic-report.html'
        if (Test-Path -LiteralPath $htmlPath) {
            Remove-Item -LiteralPath $htmlPath -Force -ErrorAction SilentlyContinue
        }

        $context = New-TestContext -RemediationMap $script:reportingRemediationMap
        $findings = @($script:directFinding, $script:manualFinding, $script:coverageFinding)
        $findingSummary = New-AssessmentFindingSummary -Findings $findings
        $workbookState = New-AssessmentWorkbookExportResult -ExportMode 'CsvFallback' -FallbackDirectory $artifactsRoot -PrimaryPath (Join-Path $artifactsRoot 'summary.csv') -SummaryPath (Join-Path $artifactsRoot 'summary.csv') -CreatedFiles @((Join-Path $artifactsRoot 'summary.csv')) -DependencyAvailable $false -Succeeded $true
        $runMetadata = New-AssessmentRunManifest `
            -AssessmentBuildVersion 'test-build' `
            -GeneratedAtUtc '2026-03-27T12:00:00Z' `
            -ExecutionMode 'Strict' `
            -RunStatus 'FailedCoverageGate' `
            -DeliverableReady:$false `
            -ScorePublishable:$false `
            -CoverageState 'Incomplete' `
            -CoverageIncomplete:$true `
            -ScoreWithheldReasons @('Mandatory coverage-blocking findings present: 1.') `
            -RunWarnings @('Coverage gap recorded.') `
            -RunErrors @() `
            -RunFailures @() `
            -CoverageFailures @() `
            -FailedEngines @() `
            -ExecutionFailureEngines @() `
            -PartialEvidenceEngines @('Exchange Online') `
            -ManualReviewLimitedEngines @('Exchange Online') `
            -CoverageBlockingFindingIds @('TEST-003') `
            -CoverageBlockingFindingCount 1 `
            -EngineResults @(
                [pscustomobject]@{
                    EngineName                  = 'Exchange Online'
                    Workload                    = 'ExchangeOnline'
                    Source                      = 'EXO'
                    Attempted                   = $true
                    DependencyReady             = $true
                    Connected                   = $true
                    ChildProcessState           = 'CompletedWithCoverageGaps'
                    ChildProcessSucceeded       = $true
                    FindingCountReturned        = 3
                    CoverageState               = 'Partial'
                    Warnings                    = @('Coverage gap recorded.')
                    Failures                    = @()
                    ChildRuntimeUsed            = [pscustomobject]@{ EngineName = 'Windows PowerShell'; PowerShellVersion = '5.1.22621.2506'; TimestampUtc = '2026-03-27T12:00:00Z' }
                    OutputArtifactPath          = ''
                    ExecutionFailed             = $false
                    CoverageBlocking            = $true
                    CoverageBlockingFindingCount = 1
                    CoverageGapFindingCount     = 1
                    ManualReviewLimited         = $true
                    ManualReviewFindingCount    = 1
                    AdvisoryFindingCount        = 0
                    CoverageBlockingFindingIds  = @('TEST-003')
                    DependencyDegradationReasons = @('Supplemental Exchange evidence remained partial.')
                }
            ) `
            -WorkbookExportResult $workbookState `
            -HtmlExportResult ([pscustomobject]@{ Generated = $false; OutputPath = $htmlPath; AllowHtmlDelivery = $true; DeliverableReady = $false; RenderSucceeded = $false; RenderFailed = $false; FailureMessage = ''; WatermarkedAsDiagnostic = $true }) `
            -Findings $findings `
            -FindingSummary $findingSummary `
            -RemediationContentLoaded:$true `
            -ParentHost 'PowerShell 7' `
            -ChildRuntimeModel 'Windows PowerShell 5.1 child-process isolation' `
            -RuntimeScratchPath $artifactsRoot `
            -ChildProcessArtifactsRetained:$true `
            -ConnectionResults ([pscustomobject]@{})
        $score = [pscustomobject]@{
            OverallScore              = $null
            Earned                    = 10
            Possible                  = 10
            ScorePublishable          = $false
            ScoreWithheldReasons      = @('Mandatory coverage-blocking findings present: 1.')
            ScoringMode               = 'Strict'
            RunStatus                 = 'FailedCoverageGate'
            PillarScores              = @()
            CoverageFailures          = @()
            CoverageIncomplete        = $true
            CoverageWarnings          = @('Coverage gap recorded.')
            FailedEngines             = @()
            ExecutionFailureEngines   = @()
            PartialEvidenceEngines    = @('Exchange Online')
            ManualReviewLimitedEngines = @('Exchange Online')
            CoverageBlockingFindingIds = @('TEST-003')
            CoverageBlockingFindingCount = 1
            ManualReviewHeavyPillars  = @('Network')
            CoverageState             = 'Incomplete'
            ScoredFindingCount        = 1
            AdvisoryFindingCount      = 0
            ManualReviewFindingCount  = 1
            CoverageFindingCount      = 1
            InformationalFindingCount = 0
            FindingSummary            = $findingSummary
        }

        { New-M365HTMLReport -Context $context -Findings $findings -OutputPath $htmlPath -PostureScore $score -RunMetadata $runMetadata -DeliverableReady $false -ScorePublishable $false -AllowHtmlDelivery $true } | Should -Not -Throw

        $html = Get-Content -LiteralPath $htmlPath -Raw
        $html | Should -Match 'Internal use only'
        $html | Should -Match 'Diagnostic output'
        $html | Should -Match 'NON-DELIVERABLE / COVERAGE FAILURE'
        $html | Should -Match 'Mandatory coverage-blocking findings present'
        $html | Should -Match 'Partial evidence engines'
        $html | Should -Match 'Manual-review-limited engines'
        $html | Should -Match 'Coverage-blocking findings: 1'
    }

    It 'renders consultant-draft readiness with manual-review separation and runtime-effective permissions' {
        $htmlPath = Join-Path $artifactsRoot 'consultant-draft-report.html'
        if (Test-Path -LiteralPath $htmlPath) {
            Remove-Item -LiteralPath $htmlPath -Force -ErrorAction SilentlyContinue
        }

        $context = New-TestContext -RemediationMap $script:reportingRemediationMap
        $context | Add-Member -NotePropertyName 'GraphContext' -NotePropertyValue ([pscustomobject]@{
                Scopes = @('Directory.Read.All', 'AppRoleAssignment.ReadWrite.All', 'IdentityRiskyUser.Read.All')
            }) -Force

        $findings = @($script:directFinding, $script:manualFinding)
        $findingSummary = New-AssessmentFindingSummary -Findings $findings
        $runMetadata = New-AssessmentRunManifest `
            -AssessmentBuildVersion 'test-build' `
            -GeneratedAtUtc '2026-03-27T12:00:00Z' `
            -ExecutionMode 'Strict' `
            -RunStatus 'Completed' `
            -DeliverableReady:$true `
            -ScorePublishable:$true `
            -ReadinessState 'ConsultantDraft' `
            -ConsultantDraftReady:$true `
            -ClientDeliverableReady:$false `
            -ReadinessReasons @('Manual-review-limited engines: Exchange Online, Teams.', 'Manual-review-heavy pillars: Applications, Network.') `
            -CoverageState 'Complete' `
            -CoverageIncomplete:$false `
            -ExecutionFailureEngines @() `
            -PartialEvidenceEngines @() `
            -ManualReviewLimitedEngines @('Exchange Online', 'Teams') `
            -CoverageBlockingFindingIds @() `
            -CoverageBlockingFindingCount 0 `
            -EngineResults @(
                [pscustomobject]@{
                    EngineName               = 'Exchange Online'
                    Workload                 = 'ExchangeOnline'
                    Source                   = 'EXO'
                    Attempted                = $true
                    DependencyReady          = $true
                    Connected                = $true
                    ChildProcessState        = 'Completed'
                    ChildProcessSucceeded    = $true
                    FindingCountReturned     = 2
                    CoverageState            = 'ManualReview'
                    ExecutionFailed          = $false
                    CoverageBlocking         = $false
                    CoverageBlockingFindingCount = 0
                    CoverageGapFindingCount  = 0
                    ManualReviewLimited      = $true
                    ManualReviewFindingCount = 1
                    AdvisoryFindingCount     = 0
                    CoverageBlockingFindingIds = @()
                    StartedAtUtc             = '2026-03-27T12:00:00Z'
                    CompletedAtUtc           = '2026-03-27T12:00:01Z'
                    DurationMs               = 1250
                    DependencyDegradationReasons = @()
                    Warnings                 = @()
                    Failures                 = @()
                    ChildRuntimeUsed         = [pscustomobject]@{ EngineName = 'Windows PowerShell'; PowerShellVersion = '5.1.22621.2506'; TimestampUtc = '2026-03-27T12:00:00Z' }
                    OutputArtifactPath       = ''
                }
            ) `
            -AssessmentDependencies @(
                [pscustomobject]@{ Area = 'Identity posture'; Type = 'OutOfScope'; Description = 'Identity posture is assessed separately by a dedicated Entra ID security assessment solution.' },
                [pscustomobject]@{ Area = 'Workload scope'; Type = 'InScope'; Description = 'This report focuses on Exchange Online, SharePoint Online, Microsoft Teams, and Defender for Office 365.' }
            ) `
            -FindingSummary $findingSummary `
            -Findings $findings `
            -ManualReviewHeavyPillars @('Applications', 'Network') `
            -WorkbookExportResult (New-AssessmentWorkbookExportResult -ExportMode 'CsvFallback' -PrimaryPath (Join-Path $artifactsRoot 'summary.csv') -FallbackDirectory $artifactsRoot -SummaryPath (Join-Path $artifactsRoot 'summary.csv') -CreatedFiles @((Join-Path $artifactsRoot 'summary.csv')) -DependencyAvailable:$false -Succeeded:$true) `
            -HtmlExportResult ([pscustomobject]@{ Generated = $true; OutputPath = $htmlPath; AllowHtmlDelivery = $true; DeliverableReady = $true; RenderSucceeded = $true; RenderFailed = $false; FailureMessage = ''; WatermarkedAsDiagnostic = $false }) `
            -ConnectionResults ([pscustomobject]@{
                    Graph = [pscustomobject]@{
                        Connected = $true
                        Scopes    = @('Directory.Read.All')
                    }
                })

        $score = [pscustomobject]@{
            OverallScore                = 91
            Earned                      = 10
            Possible                    = 11
            ScorePublishable            = $true
            ReadinessState              = 'ConsultantDraft'
            ConsultantDraftReady        = $true
            ClientDeliverableReady      = $false
            ReadinessReasons            = @('Manual-review-limited engines: Exchange Online, Teams.', 'Manual-review-heavy pillars: Applications, Network.')
            ScoreWithheldReasons        = @()
            ScoringMode                 = 'Strict'
            RunStatus                   = 'Completed'
            PillarScores                = @()
            CoverageFailures            = @()
            CoverageIncomplete          = $false
            CoverageWarnings            = @()
            FailedEngines               = @()
            ExecutionFailureEngines     = @()
            PartialEvidenceEngines      = @()
            ManualReviewLimitedEngines  = @('Exchange Online', 'Teams')
            CoverageBlockingFindingIds  = @()
            CoverageBlockingFindingCount = 0
            ManualReviewHeavyPillars    = @('Applications', 'Network')
            CoverageState               = 'Complete'
            ScoredFindingCount          = 1
            AdvisoryFindingCount        = 0
            ManualReviewFindingCount    = 1
            CoverageFindingCount        = 0
            InformationalFindingCount   = 0
            FindingSummary              = $findingSummary
        }

        New-M365HTMLReport -Context $context -Findings $findings -OutputPath $htmlPath -PostureScore $score -RunMetadata $runMetadata -DeliverableReady $true -ScorePublishable $true -AllowHtmlDelivery $true | Out-Null

        $html = Get-Content -LiteralPath $htmlPath -Raw
        $html | Should -Match 'CONSULTANT DRAFT / MANUAL REVIEW REQUIRED'
        $html | Should -Match 'Executive Dashboard'
        $html | Should -Match 'Workload Highlights'
        $html | Should -Match 'Automated Controls'
        $html | Should -Match 'Consultant Review Items'
        $html | Should -Match 'Automated control'
        $html | Should -Match 'Manual review'
        $html | Should -Match 'Findings by Severity'
        $html | Should -Match 'Assurance Composition'
        $html | Should -Match 'Findings by Workload'
        $html | Should -Match 'Workload Risk Hotspots'
        $html | Should -Match 'Manual-Review Burden by Workload'
        $html | Should -Match 'Workload Posture vs Target Baseline'
        $html | Should -Match 'Internal target baseline'
        $html | Should -Match 'Readiness outlook'
        $html | Should -Match 'Priority Actions'
        $html | Should -Match 'Assessment Dependencies'
        $html | Should -Match 'Identity posture is assessed separately by a dedicated Entra ID security assessment solution'
        $html | Should -Match 'Runtime Diagnostics'
        $html | Should -Match '>1250<'
        $html | Should -Match 'Directory.Read.All'
        $html | Should -Not -Match 'AppRoleAssignment.ReadWrite.All'
        $html | Should -Not -Match 'IdentityRiskyUser.Read.All'
        $html | Should -Match 'Automated workload posture score'
        $html | Should -Match 'Manual-review-heavy pillars reduce assurance confidence'
        $html | Should -Not -Match "<span class='internal-badge'>Internal use only</span>"
    }

    It 'renders a client-deliverable dashboard cleanly when consultant-review burden is low and chart series contain zeros' {
        $htmlPath = Join-Path $artifactsRoot 'client-deliverable-dashboard.html'
        if (Test-Path -LiteralPath $htmlPath) {
            Remove-Item -LiteralPath $htmlPath -Force -ErrorAction SilentlyContinue
        }

        $context = New-TestContext -RemediationMap $script:reportingRemediationMap
        $context | Add-Member -NotePropertyName 'GraphContext' -NotePropertyValue ([pscustomobject]@{
                Scopes = @('Directory.Read.All')
            }) -Force

        $findings = @($script:directFinding)
        $findingSummary = New-AssessmentFindingSummary -Findings $findings
        $runMetadata = New-AssessmentRunManifest `
            -AssessmentBuildVersion 'test-build' `
            -GeneratedAtUtc '2026-03-27T12:05:00Z' `
            -ExecutionMode 'Strict' `
            -RunStatus 'Completed' `
            -DeliverableReady:$true `
            -ScorePublishable:$true `
            -ReadinessState 'ClientDeliverable' `
            -ConsultantDraftReady:$false `
            -ClientDeliverableReady:$true `
            -ReadinessReasons @('Coverage complete for automated workload controls.') `
            -CoverageState 'Complete' `
            -CoverageIncomplete:$false `
            -ExecutionFailureEngines @() `
            -PartialEvidenceEngines @() `
            -ManualReviewLimitedEngines @() `
            -CoverageBlockingFindingIds @() `
            -CoverageBlockingFindingCount 0 `
            -EngineResults @(
                [pscustomobject]@{
                    EngineName                   = 'Exchange Online'
                    Workload                     = 'ExchangeOnline'
                    Source                       = 'EXO'
                    Attempted                    = $true
                    DependencyReady              = $true
                    Connected                    = $true
                    ChildProcessState            = 'Completed'
                    ChildProcessSucceeded        = $true
                    FindingCountReturned         = 1
                    CoverageState                = 'Assessed'
                    ExecutionFailed              = $false
                    CoverageBlocking             = $false
                    CoverageBlockingFindingCount = 0
                    CoverageGapFindingCount      = 0
                    ManualReviewLimited          = $false
                    ManualReviewFindingCount     = 0
                    AdvisoryFindingCount         = 0
                    CoverageBlockingFindingIds   = @()
                    StartedAtUtc                 = '2026-03-27T12:05:00Z'
                    CompletedAtUtc               = '2026-03-27T12:05:01Z'
                    DurationMs                   = 980
                    DependencyDegradationReasons = @()
                    Warnings                     = @()
                    Failures                     = @()
                    ChildRuntimeUsed             = [pscustomobject]@{ EngineName = 'Windows PowerShell'; PowerShellVersion = '5.1.22621.2506'; TimestampUtc = '2026-03-27T12:05:00Z' }
                    OutputArtifactPath           = ''
                }
            ) `
            -AssessmentDependencies @(
                [pscustomobject]@{ Area = 'Identity posture'; Type = 'OutOfScope'; Description = 'Identity posture is assessed separately by a dedicated Entra ID security assessment solution.' },
                [pscustomobject]@{ Area = 'Workload scope'; Type = 'InScope'; Description = 'This report focuses on Exchange Online, SharePoint Online, Microsoft Teams, and Defender for Office 365.' }
            ) `
            -FindingSummary $findingSummary `
            -Findings $findings `
            -ManualReviewHeavyPillars @() `
            -WorkbookExportResult (New-AssessmentWorkbookExportResult -ExportMode 'CsvFallback' -PrimaryPath (Join-Path $artifactsRoot 'client-summary.csv') -FallbackDirectory $artifactsRoot -SummaryPath (Join-Path $artifactsRoot 'client-summary.csv') -CreatedFiles @((Join-Path $artifactsRoot 'client-summary.csv')) -DependencyAvailable:$false -Succeeded:$true) `
            -HtmlExportResult ([pscustomobject]@{ Generated = $true; OutputPath = $htmlPath; AllowHtmlDelivery = $true; DeliverableReady = $true; RenderSucceeded = $true; RenderFailed = $false; FailureMessage = ''; WatermarkedAsDiagnostic = $false }) `
            -ConnectionResults ([pscustomobject]@{
                    Graph = [pscustomobject]@{
                        Connected = $true
                        Scopes    = @('Directory.Read.All')
                    }
                })

        $score = [pscustomobject]@{
            OverallScore                 = 100
            Earned                       = 10
            Possible                     = 10
            ScorePublishable             = $true
            ReadinessState               = 'ClientDeliverable'
            ConsultantDraftReady         = $false
            ClientDeliverableReady       = $true
            ReadinessReasons             = @('Coverage complete for automated workload controls.')
            ScoreWithheldReasons         = @()
            ScoringMode                  = 'Strict'
            RunStatus                    = 'Completed'
            PillarScores                 = @()
            CoverageFailures             = @()
            CoverageIncomplete           = $false
            CoverageWarnings             = @()
            FailedEngines                = @()
            ExecutionFailureEngines      = @()
            PartialEvidenceEngines       = @()
            ManualReviewLimitedEngines   = @()
            CoverageBlockingFindingIds   = @()
            CoverageBlockingFindingCount = 0
            ManualReviewHeavyPillars     = @()
            CoverageState                = 'Complete'
            ScoredFindingCount           = 1
            AdvisoryFindingCount         = 0
            ManualReviewFindingCount     = 0
            CoverageFindingCount         = 0
            InformationalFindingCount    = 0
            FindingSummary               = $findingSummary
        }

        { New-M365HTMLReport -Context $context -Findings $findings -OutputPath $htmlPath -PostureScore $score -RunMetadata $runMetadata -DeliverableReady $true -ScorePublishable $true -AllowHtmlDelivery $true } | Should -Not -Throw

        $html = Get-Content -LiteralPath $htmlPath -Raw
        $html | Should -Match 'Client deliverable ready'
        $html | Should -Not -Match '<h3>CONSULTANT DRAFT / MANUAL REVIEW REQUIRED</h3>'
        $html | Should -Match 'Executive Dashboard'
        $html | Should -Match 'Findings by Severity'
        $html | Should -Match 'Assurance Composition'
        $html | Should -Match 'Workload Posture vs Target Baseline'
        $html | Should -Match 'Internal target baseline'
        $html | Should -Match 'Workload Highlights'
        $html | Should -Match 'Priority remediation items'
        $html | Should -Match 'Failed scored controls'
        $html | Should -Match 'No acute hotspot'
        $html | Should -Not -Match 'No chart data available.'
    }
}

Describe 'Run manifest normalization' {
    It 'creates a complete success manifest with runtime metadata' {
        $finding = Set-AssessmentFindingMetadata `
            -Finding (New-AssessmentFinding -Id 'TEST-001' -Title 'Direct control' -Severity 'High' -Status 'Passed' -Evidence ([pscustomobject]@{}) -WhyItMatters 'Important' -RemediationKey 'TEST-001' -Source 'EXO' -Category 'Conditional Access' -ZeroTrustPillar 'Network' -ZeroTrustPrinciple 'Verify Explicitly' -ScoreWeight 10) `
            -Metadata (New-AssessmentEvidenceMetadata -EvidenceQuality 'DirectConfiguration')

        $manifest = New-AssessmentRunManifest `
            -AssessmentBuildVersion 'test-build' `
            -GeneratedAtUtc '2026-03-27T12:00:00Z' `
            -ExecutionMode 'Strict' `
            -RunStatus 'Completed' `
            -DeliverableReady:$true `
            -ScorePublishable:$true `
            -CoverageState 'Complete' `
            -CoverageIncomplete:$false `
            -ExecutionFailureEngines @() `
            -PartialEvidenceEngines @() `
            -ManualReviewLimitedEngines @() `
            -CoverageBlockingFindingIds @() `
            -CoverageBlockingFindingCount 0 `
            -EngineResults @(
                [pscustomobject]@{
                    EngineName                   = 'Exchange Online'
                    Workload                     = 'ExchangeOnline'
                    Source                       = 'EXO'
                    Attempted                    = $true
                    DependencyReady              = $true
                    Connected                    = $true
                    ChildProcessState            = 'Completed'
                    ChildProcessSucceeded        = $true
                    FindingCountReturned         = 1
                    CoverageState                = 'Assessed'
                    Warnings                     = @()
                    Failures                     = @()
                    ChildRuntimeUsed             = [pscustomobject]@{ EngineName = 'Windows PowerShell'; PowerShellVersion = '5.1.22621.2506'; TimestampUtc = '2026-03-27T12:00:00Z' }
                    OutputArtifactPath           = ''
                    ExecutionFailed              = $false
                    CoverageBlocking             = $false
                    CoverageBlockingFindingCount = 0
                    CoverageGapFindingCount      = 0
                    ManualReviewLimited          = $false
                    ManualReviewFindingCount     = 0
                    AdvisoryFindingCount         = 0
                    CoverageBlockingFindingIds   = @()
                    StartedAtUtc                 = '2026-03-27T12:00:00Z'
                    CompletedAtUtc               = '2026-03-27T12:00:01Z'
                    DurationMs                   = 1000
                    DependencyDegradationReasons = @()
                }
            ) `
            -AssessmentDependencies @(
                [pscustomobject]@{ Area = 'Identity posture'; Type = 'OutOfScope'; Description = 'Identity posture is assessed separately by a dedicated Entra ID security assessment solution.' }
            ) `
            -WorkbookExportResult (New-AssessmentWorkbookExportResult -ExportMode 'Workbook' -WorkbookPath 'C:\temp\assessment.xlsx' -PrimaryPath 'C:\temp\assessment.xlsx' -CreatedFiles @('C:\temp\assessment.xlsx') -DependencyAvailable $true -Succeeded $true) `
            -HtmlExportResult ([pscustomobject]@{ Generated = $true; OutputPath = 'C:\temp\report.html'; AllowHtmlDelivery = $true; DeliverableReady = $true; RenderSucceeded = $true; RenderFailed = $false; FailureMessage = ''; WatermarkedAsDiagnostic = $false }) `
            -Findings @($finding) `
            -RemediationContentLoaded:$true `
            -ChildRuntimeModel 'Windows PowerShell 5.1 child-process isolation' `
            -RuntimeScratchPath 'C:\temp' `
            -ChildProcessArtifactsRetained:$false `
            -ConnectionResults ([pscustomobject]@{ ExchangeOnline = [pscustomobject]@{ Connected = $true } })

        $manifest.RunStatus | Should -Be 'Completed'
        $manifest.ParentHost | Should -Match '\S'
        $manifest.ParentPowerShellEdition | Should -Match '\S'
        $manifest.ParentPowerShellVersion | Should -Match '\S'
        $manifest.WorkbookExportMode | Should -Be 'Workbook'
        $manifest.HtmlReportGenerated | Should -Be $true
        @($manifest.AssessmentDependencies).Count | Should -Be 1
        $manifest.EngineResults[0].DurationMs | Should -Be 1000
    }

    It 'keeps engine results, finding summary, workbook state, and html state internally consistent' {
        $scoredFinding = Set-AssessmentFindingMetadata `
            -Finding (New-AssessmentFinding -Id 'TEST-001' -Title 'Direct control' -Severity 'High' -Status 'Passed' -Evidence ([pscustomobject]@{}) -WhyItMatters 'Important' -RemediationKey 'TEST-001' -Source 'EXO' -Category 'Conditional Access' -ZeroTrustPillar 'Network' -ZeroTrustPrinciple 'Verify Explicitly' -ScoreWeight 10) `
            -Metadata (New-AssessmentEvidenceMetadata -EvidenceQuality 'DirectConfiguration')
        $manualReviewFinding = Set-AssessmentFindingMetadata `
            -Finding (New-AssessmentFinding -Id 'TEST-002' -Title 'Manual review' -Severity 'Medium' -Status 'Review' -Evidence ([pscustomobject]@{}) -WhyItMatters 'Important' -RemediationKey 'TEST-002' -Source 'EXO' -Category 'Authentication Methods' -ZeroTrustPillar 'Network' -ZeroTrustPrinciple 'Verify Explicitly' -ScoreWeight 5) `
            -Metadata (New-AssessmentEvidenceMetadata -EvidenceQuality 'ManualReview' -ManualReviewRequired $true)
        $coverageFinding = Set-AssessmentFindingMetadata `
            -Finding (New-AssessmentFinding -Id 'TEST-003' -Title 'Coverage gap' -Severity 'Medium' -Status 'Error' -Evidence ([pscustomobject]@{}) -WhyItMatters 'Important' -RemediationKey 'TEST-003' -Source 'EXO' -Category 'Conditional Access' -ZeroTrustPillar 'Network' -ZeroTrustPrinciple 'Verify Explicitly' -ScoreWeight 0) `
            -Metadata (New-AssessmentEvidenceMetadata -EvidenceQuality 'IncompleteEvidence' -IncompleteEvidence $true)
        $findings = @($scoredFinding, $manualReviewFinding, $coverageFinding)

        $workbookState = New-AssessmentWorkbookExportResult -ExportMode 'CsvFallback' -PrimaryPath 'C:\temp\summary.csv' -FallbackDirectory 'C:\temp' -CreatedFiles @('C:\temp\summary.csv') -SummaryPath 'C:\temp\summary.csv' -DependencyAvailable $false -Succeeded $true
        $htmlState = [pscustomobject]@{
            Generated               = $true
            OutputPath              = 'C:\temp\report.html'
            AllowHtmlDelivery       = $true
            DeliverableReady        = $false
            RenderSucceeded         = $true
            RenderFailed            = $false
            FailureMessage          = ''
            WatermarkedAsDiagnostic = $true
        }
        $manifest = New-AssessmentRunManifest `
            -AssessmentBuildVersion 'test-build' `
            -GeneratedAtUtc '2026-03-27T12:00:00Z' `
            -ExecutionMode 'Strict' `
            -RunStatus 'CompletedWithCoverageGaps' `
            -DeliverableReady:$false `
            -ScorePublishable:$false `
            -CoverageState 'Incomplete' `
            -CoverageIncomplete:$true `
            -ScoreWithheldReasons @('Mandatory coverage-blocking findings present: 1.') `
            -RunWarnings @('Coverage gap recorded.') `
            -RunErrors @() `
            -RunFailures @() `
            -CoverageFailures @() `
            -FailedEngines @() `
            -ExecutionFailureEngines @() `
            -PartialEvidenceEngines @('Exchange Online') `
            -ManualReviewLimitedEngines @('Exchange Online') `
            -CoverageBlockingFindingIds @('TEST-003') `
            -CoverageBlockingFindingCount 1 `
            -EngineResults @(
                [pscustomobject]@{
                    EngineName                   = 'Exchange Online'
                    Workload                     = 'ExchangeOnline'
                    Source                       = 'EXO'
                    Attempted                    = $true
                    DependencyReady              = $true
                    Connected                    = $true
                    ChildProcessState            = 'CompletedWithCoverageGaps'
                    ChildProcessSucceeded        = $true
                    FindingCountReturned         = 3
                    CoverageState                = 'Partial'
                    Warnings                     = @('Optional scopes were not granted.')
                    Failures                     = @()
                    ChildRuntimeUsed             = [pscustomobject]@{ EngineName = 'Windows PowerShell'; PowerShellVersion = '5.1.22621.2506'; TimestampUtc = '2026-03-27T12:00:00Z' }
                    OutputArtifactPath           = 'C:\temp\exchange.output.json'
                    ExecutionFailed              = $false
                    CoverageBlocking             = $true
                    CoverageBlockingFindingCount = 1
                    CoverageGapFindingCount      = 1
                    ManualReviewLimited          = $true
                    ManualReviewFindingCount     = 1
                    AdvisoryFindingCount         = 0
                    CoverageBlockingFindingIds   = @('TEST-003')
                    DependencyDegradationReasons = @('Optional scopes were not granted.')
                }
            ) `
            -WorkbookExportResult $workbookState `
            -HtmlExportResult $htmlState `
            -Findings $findings `
            -RemediationContentLoaded:$true `
            -ParentHost 'PowerShell 7' `
            -ChildRuntimeModel 'Windows PowerShell 5.1 child-process isolation' `
            -RuntimeScratchPath 'C:\temp' `
            -ChildProcessArtifactsRetained:$true `
            -ConnectionResults ([pscustomobject]@{ ExchangeOnline = [pscustomobject]@{ Connected = $true } })

        @($manifest.EngineResults).Count | Should -Be 1
        $manifest.FindingSummary.TotalFindings | Should -Be 3
        $manifest.FindingSummary.ScoredFindingCount | Should -Be 1
        $manifest.FindingSummary.ManualReviewFindingCount | Should -Be 1
        $manifest.FindingSummary.CoverageFindingCount | Should -Be 1
        $manifest.WorkbookExportResult.ExportMode | Should -Be 'CsvFallback'
        $manifest.WorkbookExportMode | Should -Be $manifest.WorkbookExportResult.ExportMode
        $manifest.HtmlExportResult.Generated | Should -Be $true
        $manifest.HtmlReportGenerated | Should -Be $manifest.HtmlExportResult.Generated
        $manifest.ScoreWithheldReasons | Should -Match 'Mandatory coverage-blocking findings present'
        $manifest.PartialEvidenceEngines | Should -Contain 'Exchange Online'
        $manifest.ManualReviewLimitedEngines | Should -Contain 'Exchange Online'
        $manifest.CoverageBlockingFindingCount | Should -Be 1
        $manifest.ExecutionFailureEngines | Should -BeNullOrEmpty
        $manifest.ParentPowerShellEdition | Should -Match '\S'
        $manifest.ParentPowerShellVersion | Should -Match '\S'
    }

    It 'calculates finding summary counts from normalized findings' {
        $scoredFinding = Set-AssessmentFindingMetadata `
            -Finding (New-AssessmentFinding -Id 'TEST-001' -Title 'Scored' -Severity 'High' -Status 'Passed' -Evidence ([pscustomobject]@{}) -WhyItMatters 'Important' -RemediationKey 'TEST-001' -Source 'EXO' -Category 'Conditional Access' -ZeroTrustPillar 'Network' -ZeroTrustPrinciple 'Verify Explicitly' -ScoreWeight 10) `
            -Metadata (New-AssessmentEvidenceMetadata -EvidenceQuality 'DirectConfiguration')
        $advisoryFinding = Set-AssessmentFindingMetadata `
            -Finding (New-AssessmentFinding -Id 'TEST-002' -Title 'Advisory' -Severity 'Low' -Status 'Passed' -Evidence ([pscustomobject]@{}) -WhyItMatters 'Important' -RemediationKey 'TEST-002' -Source 'EXO' -Category 'Tenant Hygiene' -ZeroTrustPillar 'Network' -ZeroTrustPrinciple 'Assume Breach' -ScoreWeight 1) `
            -Metadata (New-AssessmentEvidenceMetadata -EvidenceQuality 'AdvisorySignal')
        $manualReviewFinding = Set-AssessmentFindingMetadata `
            -Finding (New-AssessmentFinding -Id 'TEST-003' -Title 'Manual review' -Severity 'Medium' -Status 'Review' -Evidence ([pscustomobject]@{}) -WhyItMatters 'Important' -RemediationKey 'TEST-003' -Source 'EXO' -Category 'Privileged Access' -ZeroTrustPillar 'Network' -ZeroTrustPrinciple 'Use Least Privilege' -ScoreWeight 5) `
            -Metadata (New-AssessmentEvidenceMetadata -EvidenceQuality 'ManualReview' -ManualReviewRequired $true)
        $coverageFinding = Set-AssessmentFindingMetadata `
            -Finding (New-AssessmentFinding -Id 'TEST-004' -Title 'Coverage only' -Severity 'Medium' -Status 'Error' -Evidence ([pscustomobject]@{}) -WhyItMatters 'Important' -RemediationKey 'TEST-004' -Source 'EXO' -Category 'Conditional Access' -ZeroTrustPillar 'Network' -ZeroTrustPrinciple 'Verify Explicitly' -ScoreWeight 0) `
            -Metadata (New-AssessmentEvidenceMetadata -EvidenceQuality 'IncompleteEvidence' -IncompleteEvidence $true)
        $informationalFinding = Set-AssessmentFindingMetadata `
            -Finding (New-AssessmentFinding -Id 'TEST-005' -Title 'Info' -Severity 'Informational' -Status 'Passed' -Evidence ([pscustomobject]@{}) -WhyItMatters 'Important' -RemediationKey 'TEST-005' -Source 'EXO' -Category 'Tenant Hygiene' -ZeroTrustPillar 'Network' -ZeroTrustPrinciple 'Assume Breach' -ScoreWeight 0) `
            -Metadata (New-AssessmentEvidenceMetadata -EvidenceQuality 'Informational' -ScoreEligibility 'Informational')
        $findings = @($scoredFinding, $advisoryFinding, $manualReviewFinding, $coverageFinding, $informationalFinding)

        $summary = New-AssessmentFindingSummary -Findings $findings

        $summary.TotalFindings | Should -Be 5
        $summary.ScoredFindingCount | Should -Be 1
        $summary.AdvisoryFindingCount | Should -Be 1
        $summary.ManualReviewFindingCount | Should -Be 1
        $summary.CoverageFindingCount | Should -Be 1
        $summary.InformationalFindingCount | Should -Be 1
    }

    It 'creates a complete failed execution manifest with runtime metadata' {
        $manifest = New-AssessmentRunManifest `
            -AssessmentBuildVersion 'test-build' `
            -GeneratedAtUtc '2026-03-27T12:00:00Z' `
            -ExecutionMode 'Strict' `
            -RunStatus 'FailedExecution' `
            -DeliverableReady:$false `
            -ScorePublishable:$false `
            -CoverageState 'Failed' `
            -CoverageIncomplete:$true `
            -ScoreWithheldReasons @('Assessment execution failed before a publishable score could be produced.') `
            -RunWarnings @('Raw JSON write skipped.') `
            -RunErrors @('Assessment execution failed during HtmlRender.') `
            -RunFailures @([pscustomobject]@{ Stage = 'HtmlRender'; Message = 'Render failed'; EngineName = 'Exchange Online' }) `
            -CoverageFailures @([pscustomobject]@{ Stage = 'ChildProcessExchangeOnline'; Message = 'Exchange Online child process failed'; EngineName = 'Exchange Online' }) `
            -FailedEngines @('Exchange Online') `
            -ExecutionFailureEngines @('Exchange Online') `
            -PartialEvidenceEngines @() `
            -ManualReviewLimitedEngines @() `
            -CoverageBlockingFindingIds @() `
            -CoverageBlockingFindingCount 0 `
            -EngineResults @(
                [pscustomobject]@{
                    EngineName                   = 'Exchange Online'
                    Workload                     = 'ExchangeOnline'
                    Source                       = 'EXO'
                    Attempted                    = $true
                    DependencyReady              = $true
                    Connected                    = $false
                    ChildProcessState            = 'FailedExecution'
                    ChildProcessSucceeded        = $false
                    FindingCountReturned         = 0
                    CoverageState                = 'Failed'
                    Warnings                     = @('Exchange Online child process failed.')
                    Failures                     = @([pscustomobject]@{ Message = 'Exchange Online child process failed.' })
                    ChildRuntimeUsed             = [pscustomobject]@{ EngineName = 'Windows PowerShell'; PowerShellVersion = '5.1.22621.2506'; TimestampUtc = '2026-03-27T12:00:00Z' }
                    OutputArtifactPath           = ''
                    ExecutionFailed              = $true
                    CoverageBlocking             = $true
                    CoverageBlockingFindingCount = 0
                    CoverageGapFindingCount      = 0
                    ManualReviewLimited          = $false
                    ManualReviewFindingCount     = 0
                    AdvisoryFindingCount         = 0
                    CoverageBlockingFindingIds   = @()
                    DependencyDegradationReasons = @('Exchange Online child process failed.')
                }
            ) `
            -WorkbookExportResult (New-AssessmentWorkbookExportResult -ExportMode 'Failed' -PrimaryPath 'C:\temp' -DependencyAvailable $false -Succeeded $false -FailureMessage 'Workbook export did not run.') `
            -HtmlExportResult ([pscustomobject]@{ Generated = $false; OutputPath = 'C:\temp\report.html'; AllowHtmlDelivery = $false; DeliverableReady = $false; RenderSucceeded = $false; RenderFailed = $true; FailureMessage = 'Assessment execution failed before HTML could be produced.'; WatermarkedAsDiagnostic = $true }) `
            -Findings @() `
            -FindingSummary (New-AssessmentFindingSummary -Findings @()) `
            -RemediationContentLoaded:$false `
            -ChildRuntimeModel 'Windows PowerShell 5.1 child-process isolation' `
            -RuntimeScratchPath 'C:\temp' `
            -ChildProcessArtifactsRetained:$true `
            -ConnectionResults ([pscustomobject]@{})

        $manifest.RunStatus | Should -Be 'FailedExecution'
        $manifest.DeliverableReady | Should -Be $false
        $manifest.ScorePublishable | Should -Be $false
        $manifest.ParentHost | Should -Match '\S'
        $manifest.ParentPowerShellEdition | Should -Match '\S'
        $manifest.ParentPowerShellVersion | Should -Match '\S'
        $manifest.ExecutionFailureEngines | Should -Contain 'Exchange Online'
        $manifest.HtmlExportResult.RenderFailed | Should -Be $true
        $manifest.WorkbookExportResult.Succeeded | Should -Be $false
    }
}

Describe 'Defender EXO evidence handoff' {
    It 'treats Exchange supplemental evidence as partial when EXO was connected elsewhere in the run' {
        $context = New-TestContext -RemediationMap (New-TestRemediationMap) -ConnectedModules @{
            Graph          = $true
            ExchangeOnline = $false
        } -Cache @{}
        $context | Add-Member -NotePropertyName 'ConnectionResults' -NotePropertyValue ([pscustomobject]@{
            Graph          = [pscustomobject]@{ Connected = $true }
            ExchangeOnline = [pscustomobject]@{ Connected = $true }
        }) -Force

        Mock -ModuleName M365-Inventory-Collector Invoke-GraphRequestWithRetry {
            [pscustomobject]@{
                value = @(
                    [pscustomobject]@{
                        currentScore             = 10
                        maxScore                 = 100
                        averageComparativeScores = @()
                    }
                )
            }
        }
        Mock -ModuleName M365-Inventory-Collector Invoke-GraphCollectionRequest { @() }

        function global:Get-EOPProtectionPolicyRule { throw 'Exchange Online cmdlet unavailable in current runspace.' }
        function global:Get-AtpPolicyForO365 { throw 'Exchange Online cmdlet unavailable in current runspace.' }
        function global:Get-HostedContentFilterPolicy { param([string]$Identity) throw 'Exchange Online cmdlet unavailable in current runspace.' }

        try {
            $evidence = Get-TargetedDefenderEvidence -Context $context

            $warningText = @($evidence.CollectionWarnings) -join ' '
            $evidence.ExchangeOnlineConnected | Should -Be $true
            $evidence.ExchangeEvidenceAvailable | Should -Be $false
            $evidence.ExchangeEvidencePartial | Should -Be $true
            $evidence.ExchangeEvidenceSource | Should -Be 'ExchangeOnlineConnectedElsewhereInRun'
            $evidence.ExchangeEvidenceState | Should -Be 'LicensedButInaccessible'
            $warningText | Should -Match 'connected elsewhere in this assessment run'
            $warningText | Should -Not -Match 'module not connected'
        }
        finally {
            Remove-Item -Path function:\Get-EOPProtectionPolicyRule -Force -ErrorAction SilentlyContinue
            Remove-Item -Path function:\Get-AtpPolicyForO365 -Force -ErrorAction SilentlyContinue
            Remove-Item -Path function:\Get-HostedContentFilterPolicy -Force -ErrorAction SilentlyContinue
        }
    }

    It 'does not mark Exchange Online disconnected when shared EXO evidence is available' {
        $context = New-TestContext -RemediationMap (New-TestRemediationMap) -ConnectedModules @{
            ExchangeOnline = $true
        }
        $context | Add-Member -NotePropertyName 'M365FeatureFlags' -NotePropertyValue ([pscustomobject]@{ HasDefenderForOffice365 = $true }) -Force

        Mock Get-TargetedDefenderEvidence {
            [pscustomobject]@{
                DefenderCollected         = $true
                SecureScoreCollected      = $false
                ControlProfilesCollected  = $false
                PresetPoliciesCollected   = $true
                AtpPolicyCollected        = $true
                ZapCollected              = $true
                CollectionWarnings        = @()
                PresetPolicies            = @()
                AtpPolicy                 = [pscustomobject]@{ EnableSafeDocs = $true }
                ZapPolicy                 = [pscustomobject]@{ ZeroHourAutoSpam = 'MoveToJmf' }
                ControlProfiles           = @()
                AverageComparativeScores  = @()
                ExchangeOnlineConnected   = $true
                ExchangeEvidenceAvailable = $true
                ExchangeEvidencePartial   = $false
                ExchangeEvidenceSource    = 'ExchangeOnlineSupplemented'
                ExchangeEvidenceState     = 'Collected'
            }
        }

        Mock Get-TargetedEXOEvidence {
            [pscustomobject]@{
                AntiPhishCollected     = $true
                AntiPhishPolicies      = @([pscustomobject]@{ Name = 'Policy1'; EnableMailboxIntelligence = $true; EnableMailboxIntelligenceProtection = $true })
                SafeAttachmentsCollected = $true
                SafeAttachmentsPolicy  = @([pscustomobject]@{ Name = 'SAP'; Enabled = $true; Action = 'DynamicDelivery' })
                SafeLinksCollected     = $true
                SafeLinksPolicy        = @([pscustomobject]@{ Name = 'SL'; Enabled = $true; EnableSafeLinksForEmail = $true; TrackClicks = $true })
            }
        }

        $findings = @(Invoke-DefenderCheck -Context $context)
        $impersonationFinding = @($findings | Where-Object { $_.Id -eq 'DEF-004' })[0]

        $impersonationFinding.Evidence.ExchangeOnlineConnected | Should -Be $true
        $impersonationFinding.Evidence.ExchangeEvidenceState | Should -Be 'Collected'
        $impersonationFinding.Evidence.ExchangeEvidenceSource | Should -Be 'ExchangeOnlineSupplemented'
        $impersonationFinding.Status | Should -Be 'Passed'
    }

    It 'keeps DEF-001 free of contradictory Exchange dependency warnings when preset policy evidence was collected' {
        $context = New-TestContext -RemediationMap (New-TestRemediationMap) -ConnectedModules @{
            ExchangeOnline = $true
        }
        $context | Add-Member -NotePropertyName 'M365FeatureFlags' -NotePropertyValue ([pscustomobject]@{ HasDefenderForOffice365 = $true }) -Force

        Mock Get-TargetedDefenderEvidence {
            [pscustomobject]@{
                DefenderCollected         = $true
                SecureScoreCollected      = $false
                ControlProfilesCollected  = $false
                PresetPoliciesCollected   = $true
                AtpPolicyCollected        = $true
                ZapCollected              = $true
                CollectionWarnings        = @('Exchange Online module not connected in this collection context. Preset security policy data unavailable.')
                PresetPolicies            = @([pscustomobject]@{ Name = 'Preset Security Policy'; State = 'Enabled' })
                AtpPolicy                 = [pscustomobject]@{ EnableSafeDocs = $true }
                ZapPolicy                 = [pscustomobject]@{ ZeroHourAutoSpam = 'MoveToJmf' }
                ControlProfiles           = @()
                AverageComparativeScores  = @()
                ExchangeOnlineConnected   = $true
                ExchangeEvidenceAvailable = $true
                ExchangeEvidencePartial   = $false
                ExchangeEvidenceSource    = 'ExchangeOnlineSupplemented'
                ExchangeEvidenceState     = 'Collected'
            }
        }

        Mock Get-TargetedEXOEvidence {
            [pscustomobject]@{
                AntiPhishCollected       = $true
                AntiPhishPolicies        = @()
                SafeAttachmentsCollected = $true
                SafeAttachmentsPolicy    = @()
                SafeLinksCollected       = $true
                SafeLinksPolicy          = @()
            }
        }

        $findings = @(Invoke-DefenderCheck -Context $context)
        $presetFinding = @($findings | Where-Object { $_.Id -eq 'DEF-001' })[0]

        $presetFinding.Status | Should -Be 'Passed'
        $presetFinding.ScoreEligibility | Should -Be 'Scored'
        $presetFinding.EvidenceQuality | Should -Be 'DirectConfiguration'
        ((@($presetFinding.CollectionWarnings) -join ' ')) | Should -Not -Match 'module not connected'
    }
}

Describe 'Residual coverage-gap finding cleanup' {
    It 'keeps Defender EXO-supplemented findings out of coverage-only state when EXO evidence is unavailable' {
        $context = New-TestContext -RemediationMap (New-TestRemediationMap) -ConnectedModules @{
            ExchangeOnline = $true
        }
        $context | Add-Member -NotePropertyName 'M365FeatureFlags' -NotePropertyValue ([pscustomobject]@{ HasDefenderForOffice365 = $true }) -Force

        Mock Get-TargetedDefenderEvidence {
            [pscustomobject]@{
                DefenderCollected         = $true
                SecureScoreCollected      = $false
                ControlProfilesCollected  = $false
                PresetPoliciesCollected   = $false
                AtpPolicyCollected        = $false
                ZapCollected              = $false
                CollectionWarnings        = @('Exchange Online was connected elsewhere in this assessment run, but Defender supplemental preset policy evidence was unavailable in the current collection context.')
                PresetPolicies            = @()
                AtpPolicy                 = $null
                ZapPolicy                 = $null
                ControlProfiles           = @()
                AverageComparativeScores  = @()
                ExchangeOnlineConnected   = $true
                ExchangeEvidenceAvailable = $false
                ExchangeEvidencePartial   = $true
                ExchangeEvidenceSource    = 'ExchangeOnlineConnectedElsewhereInRun'
                ExchangeEvidenceState     = 'PartiallyCollected'
            }
        }

        Mock Get-TargetedEXOEvidence {
            [pscustomobject]@{
                AntiPhishCollected       = $false
                AntiPhishPolicies        = @()
                SafeAttachmentsCollected = $false
                SafeAttachmentsPolicy    = @()
                SafeLinksCollected       = $false
                SafeLinksPolicy          = @()
            }
        }

        $findings = @(Invoke-DefenderCheck -Context $context)
        $targetFindings = @($findings | Where-Object { $_.Id -in @('DEF-004', 'DEF-007', 'DEF-008') })

        @($targetFindings).Count | Should -Be 3
        (@($targetFindings | Where-Object { $_.ScoreEligibility -eq 'CoverageOnly' }).Count) | Should -Be 0
        (@($targetFindings | Where-Object { $_.ScoreEligibility -eq 'ManualReview' }).Count) | Should -Be 3
        (@($targetFindings | Where-Object { $_.Evidence.ExchangeOnlineConnected -ne $true }).Count) | Should -Be 0
        ((@($targetFindings | ForEach-Object { @($_.CollectionWarnings) }) -join ' ')) | Should -Not -Match 'module not connected'

        $score = Get-PostureScore -Findings $targetFindings -ScoringPolicy ([pscustomobject]@{ ScoringMode = 'Strict' })
        $score.CoverageFindingCount | Should -Be 0
        $score.CoverageBlockingFindingCount | Should -Be 0
    }

    It 'keeps EXO-018 as a manual-review finding when shared mailbox evidence is incomplete' {
        $context = New-TestContext -RemediationMap (New-TestRemediationMap) -ConnectedModules @{
            ExchangeOnline = $true
        } -Cache @{
            EXOEvidence = [pscustomobject]@{
                EXOCollected               = $true
                AntiPhishCollected         = $true
                AntiPhishPolicies          = @()
                ContentFilterCollected     = $true
                ContentFilterPolicies      = @()
                SafeLinksCollected         = $true
                SafeLinksPolicy            = @()
                SafeAttachmentsCollected   = $true
                SafeAttachmentsPolicy      = @()
                DkimCollected              = $true
                OrgConfigCollected         = $true
                AuthPoliciesCollected      = $true
                RemoteDomainsCollected     = $true
                InboundConnectorsCollected = $true
                AdminAuditCollected        = $true
                TransportConfigCollected   = $true
                TransportRulesCollected    = $true
                OutboundSpamCollected      = $true
                QuarantineCollected        = $true
                MailSecGroupsCollected     = $true
                AllUsersCollected          = $false
                CollectionWarnings         = @()
                OrgConfig                  = [pscustomobject]@{
                    OAuth2ClientProfileEnabled        = $true
                    SmtpClientAuthenticationDisabled  = $true
                }
                CollectionCompletedAtUtc   = '2026-03-26T12:00:00Z'
            }
        }

        $finding = @((Invoke-EXOCheck -Context $context) | Where-Object { $_.Id -eq 'EXO-018' })[0]

        $finding.ScoreEligibility | Should -Be 'ManualReview'
        $finding.CoverageState | Should -Be 'ManualReview'
        $finding.EvidenceState | Should -Be 'Unavailable'
        $finding.CollectionWarnings | Should -Not -BeNullOrEmpty
        (Test-IsAssessmentCoverageGapFinding -Finding $finding) | Should -Be $false
    }

    It 'keeps residual SharePoint review findings out of coverage-only state' {
        $context = New-TestContext -RemediationMap (New-TestRemediationMap) -ConnectedModules @{
            SharePointOnline = $true
            Graph = $true
        } -Cache @{
            SPOEvidence = [pscustomobject]@{
                SPOCollected                      = $true
                SPOTenantCollected                = $true
                SiteListCollected                 = $true
                SensitivityLabelsCollected        = $false
                SharePointAdminRoleQuerySucceeded = $false
                SharePointAdminRoleQueryError     = 'Role membership query returned Forbidden.'
                DlpPoliciesCollected              = $false
                AuditLogAccessible                = $true
                SiteInventoryPartial              = $false
                CollectionWarnings                = @()
                SPOTenant                         = [pscustomobject]@{
                    SharingCapability                = 'ExternalUserSharingOnly'
                    DefaultSharingLinkType           = 'Direct'
                    RequireAnonymousLinksExpireInDays = 30
                    DisallowInfectedFileDownload     = $true
                    ExternalUserExpirationRequired   = $true
                    ExternalUserExpireInDays         = 30
                }
                SPOSites                          = @()
                SensitivityLabels                 = @()
                SharePointAdminRoleNames          = @('SharePoint Administrator')
                SharePointAdminRoleMembers        = @()
                DlpPolicies                       = @()
                DlpCollectionNote                 = 'Purview DLP evidence was not available in the current run.'
                CollectionCompletedAtUtc          = '2026-03-26T12:00:00Z'
            }
        }

        $findings = @(Invoke-SPOCheck -Context $context)
        $targetFindings = @($findings | Where-Object { $_.Id -in @('SPO-005', 'SPO-011', 'SPO-015') })

        @($targetFindings).Count | Should -Be 3
        (@($targetFindings | Where-Object { $_.ScoreEligibility -eq 'CoverageOnly' }).Count) | Should -Be 0
        (@($targetFindings | Where-Object { $_.ScoreEligibility -eq 'ManualReview' }).Count) | Should -Be 3
        (@($targetFindings | Where-Object { Test-IsAssessmentCoverageGapFinding -Finding $_ }).Count) | Should -Be 0

        $score = Get-PostureScore -Findings $targetFindings -ScoringPolicy ([pscustomobject]@{ ScoringMode = 'Strict' })
        @($score.CoverageGapFindingIds | Where-Object { $null -ne $_ }).Count | Should -Be 0
        $score.CoverageFindingCount | Should -Be 0
        $score.CoverageBlockingFindingCount | Should -Be 0
    }

    It 'keeps Teams channel email integration as manual review when channel policy evidence is unavailable' {
        function global:Get-CsTeamsChannelPolicy {
            param([string]$Identity)
            throw 'Get-CsTeamsChannelPolicy cmdlet is unavailable in the current runspace.'
        }

        try {
            $context = New-TestContext -RemediationMap (New-TestRemediationMap) -ConnectedModules @{
                MicrosoftTeams = $true
                Teams = $true
            } -Cache @{
                TeamsEvidence = [pscustomobject]@{
                    TeamsCollected            = $true
                    ClientConfigCollected     = $true
                    FederationCollected       = $true
                    GuestMessagingCollected   = $true
                    MeetingPolicyCollected    = $true
                    AppPermPolicyCollected    = $true
                    AppSetupPolicyCollected   = $true
                    MeetingConfigCollected    = $true
                    CollectionWarnings        = @()
                    TeamsClientConfig         = [pscustomobject]@{ Identity = 'Global'; AllowGuestUser = $false; AllowBots = $false; AllowConnectors = $false }
                    ExternalAccessPolicy      = [pscustomobject]@{ Identity = 'Global'; AllowFederatedUsers = $false; AllowPublicUsers = $false; AllowedDomains = @() }
                    GuestConfig               = [pscustomobject]@{ Identity = 'Global'; AllowUserEditMessage = $false }
                    MeetingPolicy             = [pscustomobject]@{ Identity = 'Global'; AllowAnonymousUsersToJoinMeeting = $false; AutoAdmittedUsers = 'EveryoneInCompanyExcludingGuests'; AllowCloudRecording = $false; AllowExternalParticipantGiveRequestControl = $false; ExplicitRecordingConsent = $true }
                    AppPermPolicy             = [pscustomobject]@{ Identity = 'Global'; DefaultCatalogAppsType = 'Blocked'; GlobalCatalogAppsType = 'Blocked'; PrivateCatalogAppsType = 'Blocked' }
                    AppSetupPolicy            = [pscustomobject]@{ Identity = 'Global'; AllowSideLoading = $false }
                    TeamsSettings             = [pscustomobject]@{ Identity = 'Global'; EnableQoS = $true }
                    CollectionCompletedAtUtc  = '2026-03-26T12:00:00Z'
                }
            }

            $finding = @((Invoke-TeamsCheck -Context $context) | Where-Object { $_.Id -eq 'TEAMS-012' })[0]

            $finding.ScoreEligibility | Should -Be 'ManualReview'
            $finding.CoverageState | Should -Be 'ManualReview'
            $finding.EvidenceState | Should -Be 'Unavailable'
            (@($finding.CollectionWarnings) -join ' ') | Should -Match 'channel email policy evidence was unavailable'
            (Test-IsAssessmentCoverageGapFinding -Finding $finding) | Should -Be $false
        }
        finally {
            Remove-Item -Path function:\Get-CsTeamsChannelPolicy -Force -ErrorAction SilentlyContinue
        }
    }

    It 'keeps manual-review residual findings out of engine partial-status semantics' {
        Import-InvokeHelperFunction -FunctionName 'Get-AssessmentObjectPropertyValue'
        Import-InvokeHelperFunction -FunctionName 'ConvertTo-AssessmentObjectArray'
        Import-InvokeHelperFunction -FunctionName 'Get-AssessmentStringArray'
        Import-InvokeHelperFunction -FunctionName 'Get-AssessmentEngineCoverageState'

        $reviewFinding = Set-AssessmentFindingMetadata `
            -Finding (New-AssessmentFinding -Id 'TEAMS-012' -Title 'Channel email integration review' -Severity 'Medium' -Status 'Review' -Evidence ([pscustomobject]@{}) -WhyItMatters 'Important' -RemediationKey 'TEAMS-012' -Source 'Teams' -Category 'Collaboration Security' -ZeroTrustPillar 'Applications' -ZeroTrustPrinciple 'Use Least Privilege' -ScoreWeight 0) `
            -Metadata (New-AssessmentEvidenceMetadata -EvidenceQuality 'ManualReview' -ScoreEligibility 'ManualReview' -CoverageState 'ManualReview' -EvidenceState 'Unavailable' -ManualReviewRequired $true -CollectionWarnings @('Teams channel email policy evidence was unavailable in this run and requires manual validation.'))

        $coverageState = Get-AssessmentEngineCoverageState `
            -Attempted:$true `
            -Findings @($reviewFinding) `
            -Failures @() `
            -Warnings @('Teams channel email policy evidence was unavailable in this run and requires manual validation.')

        $coverageState | Should -Be 'ManualReview'
    }

    It 'keeps strict-mode publishable when only manual-review residual findings remain alongside scored controls' {
        $scoredFinding = Set-AssessmentFindingMetadata `
            -Finding (New-AssessmentFinding -Id 'EXO-022' -Title 'SMTP AUTH disabled' -Severity 'High' -Status 'Passed' -Evidence ([pscustomobject]@{}) -WhyItMatters 'Important' -RemediationKey 'EXO-022' -Source 'EXO' -Category 'Email Security' -ZeroTrustPillar 'Network' -ZeroTrustPrinciple 'Use Least Privilege' -ScoreWeight 7) `
            -Metadata (New-AssessmentEvidenceMetadata -EvidenceQuality 'DirectConfiguration')
        $residualReviewFinding = Set-AssessmentFindingMetadata `
            -Finding (New-AssessmentFinding -Id 'SPO-011' -Title 'Sensitivity labels review' -Severity 'Medium' -Status 'Review' -Evidence ([pscustomobject]@{}) -WhyItMatters 'Important' -RemediationKey 'SPO-011' -Source 'SPO' -Category 'Data Protection' -ZeroTrustPillar 'Data' -ZeroTrustPrinciple 'Use Least Privilege' -ScoreWeight 0) `
            -Metadata (New-AssessmentEvidenceMetadata -EvidenceQuality 'ManualReview' -ScoreEligibility 'ManualReview' -CoverageState 'ManualReview' -EvidenceState 'Unavailable' -ManualReviewRequired $true -CollectionWarnings @('Sensitivity label evidence was unavailable in this run; validate label publication and SharePoint label enablement directly in Microsoft Purview.'))

        $score = Get-PostureScore -Findings @($scoredFinding, $residualReviewFinding) -ScoringPolicy ([pscustomobject]@{ ScoringMode = 'Strict' })

        @($score.CoverageGapFindingIds | Where-Object { $null -ne $_ }).Count | Should -Be 0
        $score.CoverageFindingCount | Should -Be 0
        $score.CoverageIncomplete | Should -Be $false
        $score.CoverageState | Should -Be 'Complete'
        $score.ScorePublishable | Should -Be $true
    }
}

Describe 'Preflight validation contract' {
    BeforeAll {
        @(
            'Get-AssessmentPowerShellVersion',
            'Get-AssessmentPowerShellEdition',
            'Get-AssessmentPowerShellExecutablePath',
            'Get-AssessmentRuntimeLabel',
            'Get-AssessmentTimestampUtc',
            'Get-AssessmentObjectPropertyValue',
            'Get-AssessmentModuleDiagnostic',
            'Invoke-AssessmentPreflightValidation'
        ) | ForEach-Object {
            Import-InvokeHelperFunction -FunctionName $_
        }
    }

    It 'returns a single preflight object when blocking issues are recorded' {
        Mock Get-AssessmentModuleDiagnostic {
            [pscustomobject]@{
                ModuleName               = [string]$ModuleName
                Workload                 = [string]$Workload
                Required                 = [bool]$Required
                Status                   = 'Missing'
                Available                = $false
                InstalledVersions        = @()
                SelectedVersion          = ''
                SelectedPath             = ''
                SelectedModuleBase       = ''
                MultipleVersionsDetected = $false
                Warnings                 = @()
            }
        }

        $result = @(Invoke-AssessmentPreflightValidation -ExchangeEnabled $true -SharePointEnabled $true -TeamsEnabled $true)

        $result.Count | Should -Be 1
        $result[0].HasBlockingIssues | Should -Be $true
        @($result[0].BlockingIssues).Count | Should -Be 4
        @($result[0].BlockingIssues) | Should -Contain 'Required module [Microsoft.Graph.Authentication] for workload [Graph] is not installed.'
    }

    It 'allows direct BlockingIssues access in the caller pattern' {
        Mock Get-AssessmentModuleDiagnostic {
            [pscustomobject]@{
                ModuleName               = [string]$ModuleName
                Workload                 = [string]$Workload
                Required                 = [bool]$Required
                Status                   = 'Missing'
                Available                = $false
                InstalledVersions        = @()
                SelectedVersion          = ''
                SelectedPath             = ''
                SelectedModuleBase       = ''
                MultipleVersionsDetected = $false
                Warnings                 = @()
            }
        }

        $preflight = Invoke-AssessmentPreflightValidation -ExchangeEnabled $true -SharePointEnabled $true -TeamsEnabled $true

        { @($preflight.BlockingIssues) } | Should -Not -Throw
        @($preflight.BlockingIssues).Count | Should -Be 4
    }
}

Describe 'Least-privilege Graph scope map' {
    It 'does not request write scopes for the read-only assessment workflow' {
        $scopes = @(Get-AssessmentGraphPermissionMap | ForEach-Object { $_.Scope })

        $scopes | Should -Not -Contain 'AppRoleAssignment.ReadWrite.All'
        $scopes | Should -Not -Contain 'Policy.ReadWrite.ConditionalAccess'
        $scopes | Should -Not -Contain 'AuditLog.Read.All'
        (@($scopes | Where-Object { [string]$_ -match 'ReadWrite' }).Count) | Should -Be 0
        @($scopes).Count | Should -Be 2
        $scopes | Should -Contain 'Directory.Read.All'
        $scopes | Should -Contain 'InformationProtectionPolicy.Read'
    }
}

Describe 'Commercial-readiness semantics' {
    It 'does not include Identity in pillar score outputs for the workload-focused tool' {
        $findings = @(
            (Set-AssessmentFindingMetadata `
                -Finding (New-AssessmentFinding -Id 'EXO-022' -Title 'SMTP AUTH disabled' -Severity 'High' -Status 'Passed' -Evidence ([pscustomobject]@{}) -WhyItMatters 'Important' -RemediationKey 'EXO-022' -Source 'EXO' -Category 'Email Security' -ZeroTrustPillar 'Network' -ZeroTrustPrinciple 'Use Least Privilege' -ScoreWeight 7) `
                -Metadata (New-AssessmentEvidenceMetadata -EvidenceQuality 'DirectConfiguration')),
            (Set-AssessmentFindingMetadata `
                -Finding (New-AssessmentFinding -Id 'SPO-011' -Title 'Sensitivity labels review' -Severity 'Medium' -Status 'Review' -Evidence ([pscustomobject]@{}) -WhyItMatters 'Important' -RemediationKey 'SPO-011' -Source 'SPO' -Category 'Data Protection' -ZeroTrustPillar 'Data' -ZeroTrustPrinciple 'Use Least Privilege' -ScoreWeight 0) `
                -Metadata (New-AssessmentEvidenceMetadata -EvidenceQuality 'ManualReview' -ScoreEligibility 'ManualReview' -CoverageState 'ManualReview' -EvidenceState 'Unavailable' -ManualReviewRequired $true))
        )

        $score = Get-PostureScore -Findings $findings -ScoringPolicy ([pscustomobject]@{ ScoringMode = 'Strict' })

        @($score.PillarScores | Select-Object -ExpandProperty Pillar) | Should -Not -Contain 'Identity'
        @($score.ManualReviewHeavyPillars) | Should -Not -Contain 'Identity'
    }

    It 'marks manual-review-heavy but coverage-complete runs as consultant drafts instead of client-ready deliverables' {
        Import-InvokeHelperFunction -FunctionName 'Get-AssessmentRunReadinessProfile'

        $readiness = Get-AssessmentRunReadinessProfile `
            -RunStatus 'Completed' `
            -DeliverableReady:$true `
            -ScorePublishable:$true `
            -ManualReviewLimitedEngines @('Exchange Online', 'SharePoint Online', 'Teams', 'Defender for Office 365') `
            -ManualReviewHeavyPillars @('Applications', 'Network') `
            -ManualReviewFindingCount 24 `
            -TotalFindingCount 40

        $readiness.ReadinessState | Should -Be 'ConsultantDraft'
        $readiness.ConsultantDraftReady | Should -Be $true
        $readiness.ClientDeliverableReady | Should -Be $false
        (@($readiness.ReadinessReasons) -join ' ') | Should -Match 'Manual-review-limited engines'
    }
}

Describe 'Legacy identity-engine removal' {
    It 'removes the legacy identity engine and stale references from the workload assessment project' {
        $legacyEngineName = @('E', 'n', 't', 'r', 'a', '-Check.ps1') -join ''
        $legacyWorkloadName = @('Microsoft ', ('E', 'n', 't', 'r', 'a' -join ''), ' ID') -join ''
        $legacySourceName = @('E', 'n', 't', 'r', 'a' -join '')
        $legacyFindingPrefix = @('EN', 'TRA-') -join ''

        Test-Path (Join-Path $repoRoot ("Engines\{0}" -f $legacyEngineName)) | Should -Be $false

        $invokeScript = Get-Content (Join-Path $repoRoot 'Invoke-M365Assessment.ps1') -Raw
        $remediation = Get-Content (Join-Path $repoRoot 'RemediationContent.json') -Raw

        $invokeScript.Contains($legacyEngineName) | Should -Be $false
        $invokeScript.Contains($legacyWorkloadName) | Should -Be $false
        $invokeScript.Contains($legacyFindingPrefix) | Should -Be $false
        $invokeScript.Contains(("Source = '{0}'" -f $legacySourceName)) | Should -Be $false
        $remediation.Contains($legacyFindingPrefix) | Should -Be $false
        $remediation.Contains($legacySourceName) | Should -Be $false
        $remediation.Contains($legacyWorkloadName) | Should -Be $false
    }

    It 'does not retain legacy identity-only Graph scopes after scope reduction' {
        $scopes = @(Get-AssessmentGraphPermissionMap | ForEach-Object { [string]$_.Scope })

        $scopes | Should -Not -Contain 'Policy.Read.All'
        $scopes | Should -Not -Contain 'RoleManagement.Read.Directory'
        $scopes | Should -Not -Contain 'Application.Read.All'
        $scopes | Should -Not -Contain 'DelegatedPermissionGrant.Read.All'
        $scopes | Should -Not -Contain 'Group.Read.All'
        $scopes | Should -Not -Contain 'IdentityRiskyUser.Read.All'
        $scopes | Should -Not -Contain 'IdentityRiskEvent.Read.All'
        $scopes | Should -Not -Contain 'AccessReview.Read.All'
    }
}


