Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function ConvertTo-DefenderObjectArray {
    [CmdletBinding()]
    param([AllowNull()]$InputObject)

    if ($null -eq $InputObject) {
        return @()
    }

    return @($InputObject)
}

function ConvertTo-DefenderBooleanValue {
    [CmdletBinding()]
    param(
        [AllowNull()]$Value,
        [AllowNull()]$Default = $null
    )

    $values = @(
        ConvertTo-DefenderObjectArray -InputObject $Value |
            Where-Object { $null -ne $_ }
    )

    if (@($values).Count -eq 0) {
        return $Default
    }

    if (@($values).Count -gt 1) {
        $recognized = @()
        foreach ($entry in @($values)) {
            $normalized = ConvertTo-DefenderBooleanValue -Value $entry -Default $null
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

function Get-DefenderCleanArray {
    [CmdletBinding()]
    param([AllowNull()]$Items)

    @(
        ConvertTo-DefenderObjectArray -InputObject $Items |
            Where-Object { $null -ne $_ }
    )
}

function Get-DefenderUniqueStrings {
    [CmdletBinding()]
    param([AllowNull()]$Items)

    @(
        (Get-DefenderCleanArray -Items $Items) |
            Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } |
            ForEach-Object { [string]$_ } |
            Sort-Object -Unique
    )
}

function Get-DefenderPropertyValue {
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

    $property = $Object.PSObject.Properties[$Name]
    if ($null -ne $property) {
        return $property.Value
    }

    foreach ($candidate in $Object.PSObject.Properties) {
        if ([string]::Equals([string]$candidate.Name, $Name, [System.StringComparison]::OrdinalIgnoreCase)) {
            return $candidate.Value
        }
    }

    return $null
}

function Get-DefenderAffectedObjects {
    [CmdletBinding()]
    param([AllowNull()]$Items)

    @(Get-DefenderUniqueStrings -Items (Get-DefenderCleanArray -Items $Items))
}

function Invoke-DefenderCheck {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$Context
    )

    $findings = @()

    $newEmptyEvidence = {
        param([string[]]$Warnings)

        [pscustomobject][ordered]@{
            DefenderCollected        = $false
            SecureScoreCollected     = $false
            ControlProfilesCollected = $false
            PresetPoliciesCollected  = $false
            AtpPolicyCollected       = $false
            ZapCollected             = $false
            CollectionWarnings       = @(Get-DefenderUniqueStrings -Items $Warnings)
            SecureScore              = $null
            CurrentScore             = $null
            MaxScore                 = $null
            AverageComparativeScores = @()
            ControlProfiles          = @()
            PresetPolicies           = @()
            AtpPolicy                = $null
            ZapPolicy                = $null
        }
    }

    try {
        $evidence = Get-TargetedDefenderEvidence -Context $Context
    }
    catch {
        $evidence = & $newEmptyEvidence @([string]$_.Exception.Message)
    }

    if ($null -eq $evidence) {
        $evidence = & $newEmptyEvidence @()
    }

    $hasDefenderLicense = ConvertTo-DefenderBooleanValue -Value (
        Get-DefenderPropertyValue -Object $Context.M365FeatureFlags -Name 'HasDefenderForOffice365'
    ) -Default $false

    $connectedModules = Get-DefenderPropertyValue -Object $Context -Name 'ConnectedModules'
    $exchangeOnlineState = Get-DefenderPropertyValue -Object $connectedModules -Name 'ExchangeOnline'
    $exchangeOnlineConnectedFromContext = `
        (ConvertTo-DefenderBooleanValue -Value $exchangeOnlineState -Default $false) -or
        (ConvertTo-DefenderBooleanValue -Value (Get-DefenderPropertyValue -Object $exchangeOnlineState -Name 'Connected') -Default $false)
    $exchangeEvidenceAvailable = ConvertTo-DefenderBooleanValue -Value (Get-DefenderPropertyValue -Object $evidence -Name 'ExchangeEvidenceAvailable') -Default $false
    $exchangeEvidencePartial = ConvertTo-DefenderBooleanValue -Value (Get-DefenderPropertyValue -Object $evidence -Name 'ExchangeEvidencePartial') -Default $false
    $exchangeEvidenceSource = [string](Get-DefenderPropertyValue -Object $evidence -Name 'ExchangeEvidenceSource')
    $exchangeEvidenceState = [string](Get-DefenderPropertyValue -Object $evidence -Name 'ExchangeEvidenceState')
    if ([string]::IsNullOrWhiteSpace($exchangeEvidenceState)) {
        $exchangeEvidenceState = if ($exchangeEvidenceAvailable) {
            if ($exchangeEvidencePartial) { 'PartiallyCollected' } else { 'Collected' }
        }
        elseif ($exchangeOnlineConnectedFromContext) {
            'NotCollected'
        }
        else {
            'NotCollected'
        }
    }
    $exchangeOnlineConnected = [bool](
        $exchangeOnlineConnectedFromContext -or
        $exchangeEvidenceAvailable -or
        ($exchangeEvidenceState -in @('Collected', 'PartiallyCollected'))
    )
    $exchangeEvidenceNote = switch ($exchangeEvidenceState) {
        'Collected' { 'Exchange Online supplemental evidence was collected successfully for Defender policy evaluation.'; break }
        'PartiallyCollected' { 'Exchange Online supplemental evidence was only partially collected for Defender policy evaluation.'; break }
        'LicensedButInaccessible' { 'Exchange Online supplemental evidence appears licensed but could not be fully accessed for Defender policy evaluation.'; break }
        'Unsupported' { 'Exchange Online supplemental evidence was unavailable because the required API or cmdlet path was unsupported in this run.'; break }
        default {
            if ($exchangeOnlineConnectedFromContext) {
                'Exchange Online was connected but the required Defender supplemental evidence was not collected.'
            }
            else {
                'Exchange Online supplemental evidence was not collected in this run.'
            }
        }
    }

    $exoEvidence = $null
    $exoEvidenceError = ''
    if ($exchangeOnlineConnected) {
        try {
            $exoEvidence = Get-TargetedEXOEvidence -Context $Context
        }
        catch {
            $exoEvidenceError = [string]$_.Exception.Message
        }
    }

    $presetPoliciesCollected = ConvertTo-DefenderBooleanValue -Value (Get-DefenderPropertyValue -Object $evidence -Name 'PresetPoliciesCollected') -Default $false
    $zapCollected = ConvertTo-DefenderBooleanValue -Value (Get-DefenderPropertyValue -Object $evidence -Name 'ZapCollected') -Default $false
    $atpPolicyCollected = ConvertTo-DefenderBooleanValue -Value (Get-DefenderPropertyValue -Object $evidence -Name 'AtpPolicyCollected') -Default $false
    $secureScoreCollected = ConvertTo-DefenderBooleanValue -Value (Get-DefenderPropertyValue -Object $evidence -Name 'SecureScoreCollected') -Default $false
    $controlProfilesCollected = ConvertTo-DefenderBooleanValue -Value (Get-DefenderPropertyValue -Object $evidence -Name 'ControlProfilesCollected') -Default $false

    $presetPolicies = @(Get-DefenderCleanArray -Items (Get-DefenderPropertyValue -Object $evidence -Name 'PresetPolicies'))
    $zapPolicy = Get-DefenderPropertyValue -Object $evidence -Name 'ZapPolicy'
    $atpPolicy = Get-DefenderPropertyValue -Object $evidence -Name 'AtpPolicy'
    $currentScore = Get-DefenderPropertyValue -Object $evidence -Name 'CurrentScore'
    $maxScore = Get-DefenderPropertyValue -Object $evidence -Name 'MaxScore'
    $averageComparativeScores = @(Get-DefenderCleanArray -Items (Get-DefenderPropertyValue -Object $evidence -Name 'AverageComparativeScores'))
    $controlProfiles = @(Get-DefenderCleanArray -Items (Get-DefenderPropertyValue -Object $evidence -Name 'ControlProfiles'))

    $antiPhishCollected = ConvertTo-DefenderBooleanValue -Value (Get-DefenderPropertyValue -Object $exoEvidence -Name 'AntiPhishCollected') -Default $false
    $safeAttachmentsCollected = ConvertTo-DefenderBooleanValue -Value (Get-DefenderPropertyValue -Object $exoEvidence -Name 'SafeAttachmentsCollected') -Default $false
    $safeLinksCollected = ConvertTo-DefenderBooleanValue -Value (Get-DefenderPropertyValue -Object $exoEvidence -Name 'SafeLinksCollected') -Default $false

    $antiPhishPolicies = @(Get-DefenderCleanArray -Items (Get-DefenderPropertyValue -Object $exoEvidence -Name 'AntiPhishPolicies'))
    $safeAttachmentPolicies = @(Get-DefenderCleanArray -Items (Get-DefenderPropertyValue -Object $exoEvidence -Name 'SafeAttachmentsPolicy'))
    $safeLinksPolicies = @(Get-DefenderCleanArray -Items (Get-DefenderPropertyValue -Object $exoEvidence -Name 'SafeLinksPolicy'))

    $getObjectName = {
        param($Object)

        $name = [string](Get-DefenderPropertyValue -Object $Object -Name 'Name')
        if ([string]::IsNullOrWhiteSpace($name)) {
            $name = [string](Get-DefenderPropertyValue -Object $Object -Name 'Identity')
        }

        if ([string]::IsNullOrWhiteSpace($name)) {
            $name = [string](Get-DefenderPropertyValue -Object $Object -Name 'DisplayName')
        }

        if ([string]::IsNullOrWhiteSpace($name)) {
            $name = [string](Get-DefenderPropertyValue -Object $Object -Name 'Title')
        }

        return $name
    }

    $getEnabledState = {
        param($Object)

        $enabledValue = Get-DefenderPropertyValue -Object $Object -Name 'Enabled'
        if ($null -eq $enabledValue) {
            $enabledValue = Get-DefenderPropertyValue -Object $Object -Name 'IsEnabled'
        }

        if ($null -eq $enabledValue) {
            $enabledValue = Get-DefenderPropertyValue -Object $Object -Name 'Enable'
        }

        ConvertTo-DefenderBooleanValue -Value $enabledValue -Default $false
    }

    $getNullableDouble = {
        param($Value)

        if ($null -eq $Value -or [string]::IsNullOrWhiteSpace([string]$Value)) {
            return $null
        }

        try {
            return [double]$Value
        }
        catch {
            return $null
        }
    }

    $enabledPresetPolicyRules = @(
        foreach ($policy in @($presetPolicies)) {
            $state = [string](Get-DefenderPropertyValue -Object $policy -Name 'State')
            if ($state -eq 'Enabled') {
                $policy
            }
        }
    )

    $enabledPresetPolicyRuleNames = @(
        foreach ($policy in @($enabledPresetPolicyRules)) {
            $policyName = [string](& $getObjectName $policy)
            if (-not [string]::IsNullOrWhiteSpace($policyName)) {
                $policyName
            }
        }
    )

    $zeroHourAutoSpam = [string](Get-DefenderPropertyValue -Object $zapPolicy -Name 'ZeroHourAutoSpam')
    $zapEnabled = $null
    if (-not [string]::IsNullOrWhiteSpace($zeroHourAutoSpam)) {
        $zapEnabled = ($zeroHourAutoSpam -ne 'Disable')
    }

    $enableSafeDocs = ConvertTo-DefenderBooleanValue -Value (Get-DefenderPropertyValue -Object $atpPolicy -Name 'EnableSafeDocs') -Default $null

    $mailboxIntelligencePolicies = @(
        foreach ($policy in @($antiPhishPolicies)) {
            $enableMailboxIntelligence = ConvertTo-DefenderBooleanValue -Value (Get-DefenderPropertyValue -Object $policy -Name 'EnableMailboxIntelligence') -Default $false
            $enableMailboxIntelligenceProtection = ConvertTo-DefenderBooleanValue -Value (Get-DefenderPropertyValue -Object $policy -Name 'EnableMailboxIntelligenceProtection') -Default $false

            [pscustomobject]@{
                Name                               = [string](& $getObjectName $policy)
                EnableMailboxIntelligence          = $enableMailboxIntelligence
                EnableMailboxIntelligenceProtection = $enableMailboxIntelligenceProtection
            }
        }
    )

    $confirmedMailboxIntelligencePolicies = @(
        $mailboxIntelligencePolicies |
            Where-Object {
                $_.EnableMailboxIntelligence -and $_.EnableMailboxIntelligenceProtection
            }
    )

    $enabledSafeAttachmentPolicies = @(
        foreach ($policy in @($safeAttachmentPolicies)) {
            if (& $getEnabledState $policy) {
                $policy
            }
        }
    )

    $safeAttachmentActionStates = @(
        foreach ($policy in @($enabledSafeAttachmentPolicies)) {
            [pscustomobject]@{
                Name   = [string](& $getObjectName $policy)
                Action = [string](Get-DefenderPropertyValue -Object $policy -Name 'Action')
            }
        }
    )

    $enabledSafeLinksPolicies = @(
        foreach ($policy in @($safeLinksPolicies)) {
            if (& $getEnabledState $policy) {
                $policy
            }
        }
    )

    $safeLinksTrackingStates = @(
        foreach ($policy in @($enabledSafeLinksPolicies)) {
            [pscustomobject]@{
                Name                    = [string](& $getObjectName $policy)
                EnableSafeLinksForEmail = ConvertTo-DefenderBooleanValue -Value (Get-DefenderPropertyValue -Object $policy -Name 'EnableSafeLinksForEmail') -Default $null
                TrackClicks             = ConvertTo-DefenderBooleanValue -Value (Get-DefenderPropertyValue -Object $policy -Name 'TrackClicks') -Default $null
            }
        }
    )

    $trackedClickPolicies = @(
        $safeLinksTrackingStates |
            Where-Object { $_.TrackClicks -eq $true }
    )

    $getSupplementalReviewWarnings = {
        param(
            [Parameter(Mandatory)][string]$SettingLabel,
            [Parameter(Mandatory)][bool]$Collected
        )

        if ($Collected) {
            return @()
        }

        if (-not [string]::IsNullOrWhiteSpace($exoEvidenceError)) {
            return @(('Exchange Online supplemental evidence for {0} was unavailable in the Defender context: {1}' -f $SettingLabel, $exoEvidenceError))
        }

        if ($exchangeOnlineConnected) {
            return @(('Exchange Online supplemental evidence for {0} was unavailable in the Defender context. Validate this setting directly through Exchange Online policy review.' -f $SettingLabel))
        }

        return @(('Exchange Online was not connected for this run, so {0} requires manual validation directly in Exchange Online.' -f $SettingLabel))
    }

    $def004CollectionWarnings = @(& $getSupplementalReviewWarnings -SettingLabel 'mailbox intelligence impersonation protection' -Collected:$antiPhishCollected)
    $def007CollectionWarnings = @(& $getSupplementalReviewWarnings -SettingLabel 'Safe Attachments action settings' -Collected:$safeAttachmentsCollected)
    $def008CollectionWarnings = @(& $getSupplementalReviewWarnings -SettingLabel 'Safe Links click tracking' -Collected:$safeLinksCollected)

    $criticalUnaddressedControlProfiles = @(
        foreach ($profile in @($controlProfiles)) {
            $implementationStatus = [string](Get-DefenderPropertyValue -Object $profile -Name 'implementationStatus')
            $profileMaxScore = & $getNullableDouble (Get-DefenderPropertyValue -Object $profile -Name 'maxScore')
            if ($implementationStatus -eq 'notImplemented' -and $null -ne $profileMaxScore -and $profileMaxScore -ge 5) {
                [pscustomobject]@{
                    Title                = [string](Get-DefenderPropertyValue -Object $profile -Name 'title')
                    MaxScore             = $profileMaxScore
                    CurrentScore         = & $getNullableDouble (Get-DefenderPropertyValue -Object $profile -Name 'currentScore')
                    ImplementationStatus = $implementationStatus
                }
            }
        }
    )

    $criticalUnaddressedControlProfiles = @($criticalUnaddressedControlProfiles | Sort-Object -Property @{ Expression = 'MaxScore'; Descending = $true }, @{ Expression = 'Title'; Descending = $false })
    $topCriticalUnaddressedTitles = @(
        $criticalUnaddressedControlProfiles |
            Select-Object -First 5 |
            ForEach-Object { $_.Title }
    )

    $def001Status = if (-not $hasDefenderLicense) {
        'NotApplicable'
    }
    elseif (-not $presetPoliciesCollected) {
        'Review'
    }
    elseif (@($enabledPresetPolicyRules).Count -gt 0) {
        'Passed'
    }
    else {
        'Failed'
    }

    $findings += New-AssessmentFinding `
        -Id 'DEF-001' `
        -Title 'Preset security policies applied (Standard or Strict)' `
        -Severity 'High' `
        -Status $def001Status `
        -Evidence ([pscustomobject]@{
            HasDefenderLicense      = $hasDefenderLicense
            PresetPoliciesCollected = $presetPoliciesCollected
            EnabledPresetPolicyRules = @($enabledPresetPolicyRuleNames)
        }) `
        -WhyItMatters 'Preset security policies quickly apply a hardened protection baseline for phishing, malware, and impersonation defenses. Without them, tenants are more likely to leave high-value protection settings inconsistent or incomplete.' `
        -RemediationKey 'DEF-001' `
        -Category 'Threat Protection' `
        -AffectedObjects (Get-DefenderAffectedObjects -Items $(if (@($enabledPresetPolicyRuleNames).Count -gt 0) { $enabledPresetPolicyRuleNames } else { @($presetPolicies | ForEach-Object { & $getObjectName $_ }) })) `
        -Source 'Defender' `
        -ZeroTrustPillar 'Network' `
        -ZeroTrustPrinciple 'Assume Breach' `
        -ScoreWeight 8 `
        -ScopeExcluded ($def001Status -eq 'NotApplicable')

    $def002Status = if (-not $zapCollected) {
        'Review'
    }
    elseif ($zeroHourAutoSpam -eq 'Disable') {
        'Failed'
    }
    elseif (-not [string]::IsNullOrWhiteSpace($zeroHourAutoSpam)) {
        'Passed'
    }
    else {
        'Review'
    }

    $findings += New-AssessmentFinding `
        -Id 'DEF-002' `
        -Title 'Zero-Hour Auto Purge (ZAP) enabled' `
        -Severity 'High' `
        -Status $def002Status `
        -Evidence ([pscustomobject]@{
            ZapCollected     = $zapCollected
            ZeroHourAutoSpam = if ([string]::IsNullOrWhiteSpace($zeroHourAutoSpam)) { $null } else { $zeroHourAutoSpam }
            ZapEnabled       = $zapEnabled
        }) `
        -WhyItMatters 'Zero-Hour Auto Purge removes malicious mail after delivery when new detections appear. If it is disabled, dangerous messages can remain in user mailboxes even after Microsoft later identifies them as threats.' `
        -RemediationKey 'DEF-002' `
        -Category 'Threat Protection' `
        -AffectedObjects (Get-DefenderAffectedObjects -Items @('Default Hosted Content Filter Policy')) `
        -Source 'Defender' `
        -ZeroTrustPillar 'Network' `
        -ZeroTrustPrinciple 'Assume Breach' `
        -ScoreWeight 8

    $def003Status = if (-not $hasDefenderLicense) {
        'NotApplicable'
    }
    elseif (-not $atpPolicyCollected) {
        'Review'
    }
    elseif ($enableSafeDocs -eq $true) {
        'Passed'
    }
    elseif ($enableSafeDocs -eq $false) {
        'Failed'
    }
    else {
        'Review'
    }

    $findings += New-AssessmentFinding `
        -Id 'DEF-003' `
        -Title 'Safe Documents enabled for Office clients' `
        -Severity 'Medium' `
        -Status $def003Status `
        -Evidence ([pscustomobject]@{
            HasDefenderLicense = $hasDefenderLicense
            AtpPolicyCollected = $atpPolicyCollected
            EnableSafeDocs     = $enableSafeDocs
        }) `
        -WhyItMatters 'Safe Documents helps Office clients validate files against Defender intelligence before users fully trust them. Without it, malicious documents have a clearer path from email into end-user workflows.' `
        -RemediationKey 'DEF-003' `
        -Category 'Threat Protection' `
        -AffectedObjects (Get-DefenderAffectedObjects -Items @('ATP Policy for Office 365')) `
        -Source 'Defender' `
        -ZeroTrustPillar 'Applications' `
        -ZeroTrustPrinciple 'Assume Breach' `
        -ScoreWeight 5 `
        -ScopeExcluded ($def003Status -eq 'NotApplicable')

    $def004Status = if (-not $hasDefenderLicense) {
        'NotApplicable'
    }
    elseif (-not $antiPhishCollected) {
        'Review'
    }
    elseif (@($confirmedMailboxIntelligencePolicies).Count -gt 0) {
        'Passed'
    }
    elseif (@($mailboxIntelligencePolicies).Count -gt 0) {
        'Failed'
    }
    else {
        'Review'
    }

    $findings += New-AssessmentFinding `
        -Id 'DEF-004' `
        -Title 'Impersonation intelligence enabled' `
        -Severity 'High' `
        -Status $def004Status `
        -Evidence ([pscustomobject]@{
            HasDefenderLicense          = $hasDefenderLicense
            ExchangeOnlineConnected     = $exchangeOnlineConnected
            ExchangeOnlineConnectedFromContext = $exchangeOnlineConnectedFromContext
            ExchangeEvidenceAvailable   = $exchangeEvidenceAvailable
            ExchangeEvidencePartial     = $exchangeEvidencePartial
            ExchangeEvidenceState       = $exchangeEvidenceState
            ExchangeEvidenceSource      = if ([string]::IsNullOrWhiteSpace($exchangeEvidenceSource)) { $null } else { $exchangeEvidenceSource }
            ExchangeEvidenceNote        = if ([string]::IsNullOrWhiteSpace($exchangeEvidenceNote)) { $null } else { $exchangeEvidenceNote }
            AntiPhishCollected          = $antiPhishCollected
            ExoEvidenceError            = if ([string]::IsNullOrWhiteSpace($exoEvidenceError)) { $null } else { $exoEvidenceError }
            Policies                    = @($mailboxIntelligencePolicies)
        }) `
        -WhyItMatters 'Mailbox intelligence helps Defender identify likely impersonation attempts by learning trusted sender patterns. When it is not enabled, users lose an additional layer of detection against targeted phishing attacks.' `
        -RemediationKey 'DEF-004' `
        -Category 'Threat Protection' `
        -AffectedObjects (Get-DefenderAffectedObjects -Items $(if (@($confirmedMailboxIntelligencePolicies).Count -gt 0) { @($confirmedMailboxIntelligencePolicies | ForEach-Object { $_.Name }) } else { @($mailboxIntelligencePolicies | ForEach-Object { $_.Name }) })) `
        -Source 'Defender' `
        -ZeroTrustPillar 'Network' `
        -ZeroTrustPrinciple 'Assume Breach' `
        -ScoreWeight 7 `
        -ScopeExcluded ($def004Status -eq 'NotApplicable')

    $secureScorePercentage = $null
    $currentScoreNumeric = & $getNullableDouble $currentScore
    $maxScoreNumeric = & $getNullableDouble $maxScore
    if ($null -ne $currentScoreNumeric -and $null -ne $maxScoreNumeric -and $maxScoreNumeric -gt 0) {
        $secureScorePercentage = [Math]::Round((($currentScoreNumeric / $maxScoreNumeric) * 100.0), 2)
    }

    $def005Status = if ($secureScoreCollected) { 'Passed' } else { 'Review' }
    $findings += New-AssessmentFinding `
        -Id 'DEF-005' `
        -Title 'Secure Score - current score captured' `
        -Severity 'Informational' `
        -Status $def005Status `
        -Evidence ([pscustomobject]@{
            SecureScoreCollected     = $secureScoreCollected
            CurrentScore             = $currentScoreNumeric
            MaxScore                 = $maxScoreNumeric
            ScorePercentage          = $secureScorePercentage
            AverageComparativeScores = @($averageComparativeScores)
        }) `
        -WhyItMatters 'Secure Score provides a current snapshot of how much of Microsoft''s recommended security posture is in place. Capturing it gives reviewers a baseline for trending improvement over time.' `
        -RemediationKey 'DEF-005' `
        -Category 'Threat Protection' `
        -AffectedObjects @() `
        -Source 'Defender' `
        -ZeroTrustPillar 'Network' `
        -ZeroTrustPrinciple 'Assume Breach' `
        -ScoreWeight 2

    $def006Status = if (-not $hasDefenderLicense) { 'NotApplicable' } else { 'Review' }
    $findings += New-AssessmentFinding `
        -Id 'DEF-006' `
        -Title 'Attack Surface Reduction - priority account protection' `
        -Severity 'Medium' `
        -Status $def006Status `
        -Evidence ([pscustomobject]@{
            HasDefenderLicense   = $hasDefenderLicense
            ManualReviewRequired = $true
            Note                 = 'Verify that priority accounts (executives, admins) are tagged in Microsoft Defender for Office 365 for enhanced monitoring.'
        }) `
        -WhyItMatters 'Priority account tagging helps Defender apply extra attention to the people most likely to be targeted in phishing and business email compromise campaigns. Without deliberate tagging, enhanced monitoring can miss the users who need it most.' `
        -RemediationKey 'DEF-006' `
        -Category 'Threat Protection' `
        -AffectedObjects @() `
        -Source 'Defender' `
        -ZeroTrustPillar 'Network' `
        -ZeroTrustPrinciple 'Assume Breach' `
        -ScoreWeight 5 `
        -ScopeExcluded ($def006Status -eq 'NotApplicable')

    $def007Status = if (-not $hasDefenderLicense) {
        'NotApplicable'
    }
    elseif (-not $safeAttachmentsCollected) {
        'Review'
    }
    elseif (@($safeAttachmentActionStates | Where-Object { $_.Action -in @('DynamicDelivery', 'Block') }).Count -gt 0) {
        'Passed'
    }
    elseif (@($safeAttachmentActionStates).Count -gt 0) {
        'Failed'
    }
    else {
        'Review'
    }

    $findings += New-AssessmentFinding `
        -Id 'DEF-007' `
        -Title 'Detonation-based scanning (dynamic delivery) configured' `
        -Severity 'High' `
        -Status $def007Status `
        -Evidence ([pscustomobject]@{
            HasDefenderLicense      = $hasDefenderLicense
            ExchangeOnlineConnected = $exchangeOnlineConnected
            ExchangeOnlineConnectedFromContext = $exchangeOnlineConnectedFromContext
            ExchangeEvidenceAvailable = $exchangeEvidenceAvailable
            ExchangeEvidencePartial   = $exchangeEvidencePartial
            ExchangeEvidenceState     = $exchangeEvidenceState
            ExchangeEvidenceSource    = if ([string]::IsNullOrWhiteSpace($exchangeEvidenceSource)) { $null } else { $exchangeEvidenceSource }
            ExchangeEvidenceNote      = if ([string]::IsNullOrWhiteSpace($exchangeEvidenceNote)) { $null } else { $exchangeEvidenceNote }
            SafeAttachmentsCollected = $safeAttachmentsCollected
            ExoEvidenceError        = if ([string]::IsNullOrWhiteSpace($exoEvidenceError)) { $null } else { $exoEvidenceError }
            Policies                = @($safeAttachmentActionStates)
        }) `
        -WhyItMatters 'Safe Attachments action settings determine whether suspicious content is detonated and withheld before users can open it. If all active policies allow or effectively disable protection, malicious attachments are more likely to reach users intact.' `
        -RemediationKey 'DEF-007' `
        -Category 'Threat Protection' `
        -AffectedObjects (Get-DefenderAffectedObjects -Items @($safeAttachmentActionStates | ForEach-Object { $_.Name })) `
        -Source 'Defender' `
        -ZeroTrustPillar 'Network' `
        -ZeroTrustPrinciple 'Assume Breach' `
        -ScoreWeight 7 `
        -ScopeExcluded ($def007Status -eq 'NotApplicable')

    $def008Status = if (-not $hasDefenderLicense) {
        'NotApplicable'
    }
    elseif (-not $safeLinksCollected) {
        'Review'
    }
    elseif (@($trackedClickPolicies).Count -gt 0) {
        'Passed'
    }
    elseif (@($safeLinksTrackingStates).Count -gt 0) {
        'Failed'
    }
    else {
        'Review'
    }

    $findings += New-AssessmentFinding `
        -Id 'DEF-008' `
        -Title 'Safe Links - track user clicks enabled' `
        -Severity 'Medium' `
        -Status $def008Status `
        -Evidence ([pscustomobject]@{
            HasDefenderLicense      = $hasDefenderLicense
            ExchangeOnlineConnected = $exchangeOnlineConnected
            ExchangeOnlineConnectedFromContext = $exchangeOnlineConnectedFromContext
            ExchangeEvidenceAvailable = $exchangeEvidenceAvailable
            ExchangeEvidencePartial   = $exchangeEvidencePartial
            ExchangeEvidenceState     = $exchangeEvidenceState
            ExchangeEvidenceSource    = if ([string]::IsNullOrWhiteSpace($exchangeEvidenceSource)) { $null } else { $exchangeEvidenceSource }
            ExchangeEvidenceNote      = if ([string]::IsNullOrWhiteSpace($exchangeEvidenceNote)) { $null } else { $exchangeEvidenceNote }
            SafeLinksCollected      = $safeLinksCollected
            ExoEvidenceError        = if ([string]::IsNullOrWhiteSpace($exoEvidenceError)) { $null } else { $exoEvidenceError }
            Policies                = @($safeLinksTrackingStates)
        }) `
        -WhyItMatters 'Click tracking in Safe Links gives defenders visibility into user interaction with rewritten URLs and improves post-delivery threat response. Without it, malicious link activity is harder to trace and investigate.' `
        -RemediationKey 'DEF-008' `
        -Category 'Threat Protection' `
        -AffectedObjects (Get-DefenderAffectedObjects -Items @($safeLinksTrackingStates | ForEach-Object { $_.Name })) `
        -Source 'Defender' `
        -ZeroTrustPillar 'Network' `
        -ZeroTrustPrinciple 'Assume Breach' `
        -ScoreWeight 5 `
        -ScopeExcluded ($def008Status -eq 'NotApplicable')

    $criticalUnaddressedCount = @($criticalUnaddressedControlProfiles).Count
    $def009Status = if (-not $controlProfilesCollected) {
        'Review'
    }
    elseif ($criticalUnaddressedCount -eq 0) {
        'Passed'
    }
    elseif ($criticalUnaddressedCount -le 5) {
        'Review'
    }
    else {
        'Failed'
    }

    $findings += New-AssessmentFinding `
        -Id 'DEF-009' `
        -Title 'Secure Score control profiles - critical unaddressed items' `
        -Severity 'Medium' `
        -Status $def009Status `
        -Evidence ([pscustomobject]@{
            ControlProfilesCollected    = $controlProfilesCollected
            CriticalUnaddressedCount    = $criticalUnaddressedCount
            CriticalUnaddressedControls = @($criticalUnaddressedControlProfiles)
        }) `
        -WhyItMatters 'High-weight Secure Score controls usually represent impactful protection gaps with measurable defensive value. A growing list of unimplemented critical controls often points to meaningful exposure that still needs attention.' `
        -RemediationKey 'DEF-009' `
        -Category 'Threat Protection' `
        -AffectedObjects (Get-DefenderAffectedObjects -Items $topCriticalUnaddressedTitles) `
        -Source 'Defender' `
        -ZeroTrustPillar 'Network' `
        -ZeroTrustPrinciple 'Assume Breach' `
        -ScoreWeight 5

    $def010Status = if (-not $hasDefenderLicense) { 'NotApplicable' } else { 'Review' }
    $findings += New-AssessmentFinding `
        -Id 'DEF-010' `
        -Title 'Threat intelligence - attack simulation training enabled' `
        -Severity 'Low' `
        -Status $def010Status `
        -Evidence ([pscustomobject]@{
            HasDefenderLicense   = $hasDefenderLicense
            ManualReviewRequired = $true
            Note                 = 'Attack Simulation Training status requires manual verification in the Microsoft Defender portal under Email & Collaboration > Attack simulation training.'
        }) `
        -WhyItMatters 'Attack simulation training helps measure user susceptibility to phishing and improves awareness over time. Because it is not validated through this API path, manual confirmation is needed to know whether the capability is actually in use.' `
        -RemediationKey 'DEF-010' `
        -Category 'Threat Protection' `
        -AffectedObjects @() `
        -Source 'Defender' `
        -ZeroTrustPillar 'Network' `
        -ZeroTrustPrinciple 'Assume Breach' `
        -ScoreWeight 3 `
        -ScopeExcluded ($def010Status -eq 'NotApplicable')


    $collectorTimestampUtc = [string](Get-DefenderPropertyValue -Object $evidence -Name 'CollectionCompletedAtUtc')
    if ([string]::IsNullOrWhiteSpace($collectorTimestampUtc)) {
        $collectorTimestampUtc = [string](Get-DefenderPropertyValue -Object $evidence -Name 'CollectionStartedAtUtc')
    }
    $collectionWarnings = @(Get-DefenderUniqueStrings -Items (Get-DefenderPropertyValue -Object $evidence -Name 'CollectionWarnings'))
    $def001CollectionWarnings = if ($presetPoliciesCollected) {
        @()
    } else {
        @(
            foreach ($warning in @($collectionWarnings)) {
                if ([string]$warning -match '(?i)preset security policy|preset policy') {
                    [string]$warning
                }
            }
        ) | Sort-Object -Unique
    }

    $metadataByFindingId = @{
        'DEF-001' = if (-not $hasDefenderLicense) {
            New-AssessmentEvidenceMetadata -EvidenceQuality 'Informational' -ScoreEligibility 'Informational' -CoverageState 'NotApplicable' -EvidenceState 'Unavailable' -SourceCommands @('Get-EOPProtectionPolicyRule') -ObjectIdentifiers @('PresetSecurityPolicies') -CollectionTimestampUtc $collectorTimestampUtc
        } elseif ($presetPoliciesCollected) {
            New-AssessmentEvidenceMetadata -EvidenceQuality 'DirectConfiguration' -ScoreEligibility 'Scored' -CoverageState 'Assessed' -EvidenceState 'Collected' -SourceCommands @('Get-EOPProtectionPolicyRule') -ObjectIdentifiers $(if (@($enabledPresetPolicyRuleNames).Count -gt 0) { @($enabledPresetPolicyRuleNames) } elseif (@($presetPolicies).Count -gt 0) { @($presetPolicies | ForEach-Object { & $getObjectName $_ }) } else { @('PresetSecurityPolicies') }) -CollectionWarnings @($def001CollectionWarnings) -CollectionTimestampUtc $collectorTimestampUtc
        } else {
            New-AssessmentEvidenceMetadata -EvidenceQuality 'ManualReview' -ScoreEligibility 'ManualReview' -CoverageState 'ManualReview' -EvidenceState 'Unavailable' -SourceCommands @('Get-EOPProtectionPolicyRule') -ObjectIdentifiers @('PresetSecurityPolicies') -ManualReviewRequired $true -ManualReviewNote 'Preset security policy state could not be validated through clean Exchange Online supplemental evidence in this run. Confirm directly in Exchange Online and Defender policy review before treating this as a control conclusion.' -CollectionWarnings @($def001CollectionWarnings) -CollectionTimestampUtc $collectorTimestampUtc
        }
        'DEF-004' = if (-not $hasDefenderLicense) { New-AssessmentEvidenceMetadata -EvidenceQuality 'Informational' -ScoreEligibility 'Informational' -CoverageState 'NotApplicable' -EvidenceState 'Unavailable' -SourceCommands @('Get-AntiPhishPolicy') -ObjectIdentifiers @($mailboxIntelligencePolicies | ForEach-Object { $_.Name }) -CollectionTimestampUtc $collectorTimestampUtc } else { New-AssessmentEvidenceMetadata -EvidenceQuality 'ManualReview' -ScoreEligibility 'ManualReview' -CoverageState 'ManualReview' -EvidenceState $(if ($antiPhishCollected) { 'Collected' } else { 'Unavailable' }) -SourceCommands @('Get-AntiPhishPolicy') -ObjectIdentifiers @($mailboxIntelligencePolicies | ForEach-Object { $_.Name }) -ManualReviewRequired $true -ManualReviewNote 'Mailbox intelligence impersonation protection is validated here through Exchange Online supplemental evidence and remains a consultant-reviewed control.' -CollectionWarnings @($def004CollectionWarnings) -CollectionTimestampUtc $collectorTimestampUtc }
        'DEF-005' = New-AssessmentEvidenceMetadata -EvidenceQuality 'AdvisorySignal' -ObjectIdentifiers @('SecureScore') -CollectionWarnings @($collectionWarnings) -CollectionTimestampUtc $collectorTimestampUtc -ScoreEligibility 'Informational'
        'DEF-006' = New-AssessmentEvidenceMetadata -EvidenceQuality 'BusinessContextReview' -ObjectIdentifiers @('PriorityAccounts') -ManualReviewRequired $true -ManualReviewNote 'Validate priority account definition, protected-user coverage, and responder workflow in the Defender portal.' -CollectionWarnings @($collectionWarnings) -CollectionTimestampUtc $collectorTimestampUtc
        'DEF-007' = if (-not $hasDefenderLicense) { New-AssessmentEvidenceMetadata -EvidenceQuality 'Informational' -ScoreEligibility 'Informational' -CoverageState 'NotApplicable' -EvidenceState 'Unavailable' -SourceCommands @('Get-SafeAttachmentPolicy') -ObjectIdentifiers @($safeAttachmentActionStates | ForEach-Object { $_.Name }) -CollectionTimestampUtc $collectorTimestampUtc } else { New-AssessmentEvidenceMetadata -EvidenceQuality 'ManualReview' -ScoreEligibility 'ManualReview' -CoverageState 'ManualReview' -EvidenceState $(if ($safeAttachmentsCollected) { 'Collected' } else { 'Unavailable' }) -SourceCommands @('Get-SafeAttachmentPolicy') -ObjectIdentifiers @($safeAttachmentActionStates | ForEach-Object { $_.Name }) -ManualReviewRequired $true -ManualReviewNote 'Safe Attachments action strength remains a consultant-reviewed control because this Defender finding depends on Exchange Online supplemental evidence.' -CollectionWarnings @($def007CollectionWarnings) -CollectionTimestampUtc $collectorTimestampUtc }
        'DEF-008' = if (-not $hasDefenderLicense) { New-AssessmentEvidenceMetadata -EvidenceQuality 'Informational' -ScoreEligibility 'Informational' -CoverageState 'NotApplicable' -EvidenceState 'Unavailable' -SourceCommands @('Get-SafeLinksPolicy') -ObjectIdentifiers @($safeLinksTrackingStates | ForEach-Object { $_.Name }) -CollectionTimestampUtc $collectorTimestampUtc } else { New-AssessmentEvidenceMetadata -EvidenceQuality 'ManualReview' -ScoreEligibility 'ManualReview' -CoverageState 'ManualReview' -EvidenceState $(if ($safeLinksCollected) { 'Collected' } else { 'Unavailable' }) -SourceCommands @('Get-SafeLinksPolicy') -ObjectIdentifiers @($safeLinksTrackingStates | ForEach-Object { $_.Name }) -ManualReviewRequired $true -ManualReviewNote 'Safe Links click tracking remains a consultant-reviewed control because this Defender finding depends on Exchange Online supplemental evidence.' -CollectionWarnings @($def008CollectionWarnings) -CollectionTimestampUtc $collectorTimestampUtc }
        'DEF-009' = New-AssessmentEvidenceMetadata -EvidenceQuality 'AdvisorySignal' -ObjectIdentifiers @($topCriticalUnaddressedTitles) -CollectionWarnings @($collectionWarnings) -CollectionTimestampUtc $collectorTimestampUtc -ScoreEligibility 'Advisory'
        'DEF-010' = New-AssessmentEvidenceMetadata -EvidenceQuality 'ManualReview' -ObjectIdentifiers @('AttackSimulationTraining') -ManualReviewRequired $true -ManualReviewNote 'Attack simulation usage and program maturity require manual portal validation and stakeholder review.' -CollectionWarnings @($collectionWarnings) -CollectionTimestampUtc $collectorTimestampUtc
    }

    foreach ($finding in @($findings)) {
        $findingId = [string](Get-DefenderPropertyValue -Object $finding -Name 'Id')
        $metadata = if ($metadataByFindingId.ContainsKey($findingId)) {
            $metadataByFindingId[$findingId]
        }
        else {
            $defaultStatus = [string](Get-DefenderPropertyValue -Object $finding -Name 'Status')
            New-AssessmentEvidenceMetadata -EvidenceQuality $(if ($defaultStatus -eq 'Error') { 'IncompleteEvidence' } elseif ($defaultStatus -eq 'Review') { 'ManualReview' } else { [string](Get-DefenderPropertyValue -Object (Get-DefenderPropertyValue -Object $finding -Name 'Evidence') -Name 'EvidenceQuality') }) -ManualReviewRequired ($defaultStatus -eq 'Review') -ObjectIdentifiers (Get-DefenderAffectedObjects -Items (Get-DefenderPropertyValue -Object $finding -Name 'AffectedObjects')) -CollectionWarnings @($collectionWarnings) -CollectionTimestampUtc $collectorTimestampUtc
        }

        Set-AssessmentFindingMetadata -Finding $finding -Metadata $metadata | Out-Null
    }

    return @($findings)
}
