Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function ConvertTo-TeamsObjectArray {
    [CmdletBinding()]
    param([AllowNull()]$InputObject)

    if ($null -eq $InputObject) {
        return @()
    }

    return @($InputObject)
}

function ConvertTo-TeamsBooleanValue {
    [CmdletBinding()]
    param(
        [AllowNull()]$Value,
        [AllowNull()]$Default = $null
    )

    $values = @(
        ConvertTo-TeamsObjectArray -InputObject $Value |
            Where-Object { $null -ne $_ }
    )

    if (@($values).Count -eq 0) {
        return $Default
    }

    if (@($values).Count -gt 1) {
        $recognized = @()
        foreach ($entry in @($values)) {
            $normalized = ConvertTo-TeamsBooleanValue -Value $entry -Default $null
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

function Get-TeamsCleanArray {
    [CmdletBinding()]
    param([AllowNull()]$Items)

    @(
        ConvertTo-TeamsObjectArray -InputObject $Items |
            Where-Object { $null -ne $_ }
    )
}

function Get-TeamsUniqueStrings {
    [CmdletBinding()]
    param([AllowNull()]$Items)

    @(
        (Get-TeamsCleanArray -Items $Items) |
            Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } |
            ForEach-Object { [string]$_ } |
            Sort-Object -Unique
    )
}

function Get-TeamsPropertyValue {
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

function Get-TeamsAffectedObjects {
    [CmdletBinding()]
    param([AllowNull()]$Items)

    @(Get-TeamsUniqueStrings -Items (Get-TeamsCleanArray -Items $Items))
}

function Invoke-TeamsCheck {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$Context
    )

    $findings = @()

    $connectedModules = Get-TeamsPropertyValue -Object $Context -Name 'ConnectedModules'
    $microsoftTeamsState = Get-TeamsPropertyValue -Object $connectedModules -Name 'MicrosoftTeams'
    $teamsAliasState = Get-TeamsPropertyValue -Object $connectedModules -Name 'Teams'
    $microsoftTeamsConnected = `
        (ConvertTo-TeamsBooleanValue -Value $microsoftTeamsState -Default $false) -or
        (ConvertTo-TeamsBooleanValue -Value (Get-TeamsPropertyValue -Object $microsoftTeamsState -Name 'Connected') -Default $false)
    $teamsAliasConnected = `
        (ConvertTo-TeamsBooleanValue -Value $teamsAliasState -Default $false) -or
        (ConvertTo-TeamsBooleanValue -Value (Get-TeamsPropertyValue -Object $teamsAliasState -Name 'Connected') -Default $false)

    if (-not ($microsoftTeamsConnected -or $teamsAliasConnected)) {
        $finding = New-AssessmentFinding `
            -Id 'TEAMS-000' `
            -Title 'Microsoft Teams module not connected' `
            -Severity 'Medium' `
            -Status 'Error' `
            -Evidence ([pscustomobject]@{
                Error = 'Microsoft Teams PowerShell module was not connected. Teams checks were skipped.'
            }) `
            -WhyItMatters 'Without a Teams module connection, all Teams security checks are skipped and coverage is incomplete.' `
            -RemediationKey 'TEAMS-000' `
            -Category 'Collaboration Security' `
            -AffectedObjects @() `
            -Source 'Teams' `
            -ZeroTrustPillar 'Applications' `
            -ZeroTrustPrinciple 'Assume Breach' `
            -ScoreWeight 0
        $finding.CoverageState = 'Failed'
        $finding.EvidenceState = 'Unavailable'
        $finding.FindingType = 'CoverageFailure'
        $finding.Evidence | Add-Member -NotePropertyName 'CoverageFailure' -NotePropertyValue $true -Force
        $findings += $finding

        return @($findings)
    }

    $newEmptyEvidence = {
        param([string[]]$Warnings)

        [pscustomobject][ordered]@{
            TeamsCollected           = $false
            ClientConfigCollected    = $false
            FederationCollected      = $false
            GuestMessagingCollected  = $false
            MeetingPolicyCollected   = $false
            MessagingPolicyCollected = $false
            AppPermPolicyCollected   = $false
            AppSetupPolicyCollected  = $false
            MeetingConfigCollected   = $false
            CollectionWarnings       = @(Get-TeamsUniqueStrings -Items $Warnings)
            TeamsClientConfig        = $null
            ExternalAccessPolicy     = $null
            GuestConfig              = $null
            MeetingPolicy            = $null
            MessagingPolicy          = $null
            AppPermPolicy            = $null
            AppSetupPolicy           = $null
            TeamsSettings            = $null
        }
    }

    try {
        $evidence = Get-TargetedTeamsEvidence -Context $Context
    }
    catch {
        $evidence = & $newEmptyEvidence @([string]$_.Exception.Message)
    }

    if ($null -eq $evidence) {
        $evidence = & $newEmptyEvidence @()
    }

    $getObjectName = {
        param($Object)

        $name = [string](Get-TeamsPropertyValue -Object $Object -Name 'Identity')
        if ([string]::IsNullOrWhiteSpace($name)) {
            $name = [string](Get-TeamsPropertyValue -Object $Object -Name 'Name')
        }

        if ([string]::IsNullOrWhiteSpace($name)) {
            $name = [string](Get-TeamsPropertyValue -Object $Object -Name 'DisplayName')
        }

        return $name
    }

    $clientConfigCollected = ConvertTo-TeamsBooleanValue -Value (Get-TeamsPropertyValue -Object $evidence -Name 'ClientConfigCollected') -Default $false
    $federationCollected = ConvertTo-TeamsBooleanValue -Value (Get-TeamsPropertyValue -Object $evidence -Name 'FederationCollected') -Default $false
    $guestMessagingCollected = ConvertTo-TeamsBooleanValue -Value (Get-TeamsPropertyValue -Object $evidence -Name 'GuestMessagingCollected') -Default $false
    $meetingPolicyCollected = ConvertTo-TeamsBooleanValue -Value (Get-TeamsPropertyValue -Object $evidence -Name 'MeetingPolicyCollected') -Default $false
    $appPermPolicyCollected = ConvertTo-TeamsBooleanValue -Value (Get-TeamsPropertyValue -Object $evidence -Name 'AppPermPolicyCollected') -Default $false
    $appSetupPolicyCollected = ConvertTo-TeamsBooleanValue -Value (Get-TeamsPropertyValue -Object $evidence -Name 'AppSetupPolicyCollected') -Default $false
    $meetingConfigCollected = ConvertTo-TeamsBooleanValue -Value (Get-TeamsPropertyValue -Object $evidence -Name 'MeetingConfigCollected') -Default $false

    $teamsClientConfig = Get-TeamsPropertyValue -Object $evidence -Name 'TeamsClientConfig'
    $externalAccessPolicy = Get-TeamsPropertyValue -Object $evidence -Name 'ExternalAccessPolicy'
    $guestConfig = Get-TeamsPropertyValue -Object $evidence -Name 'GuestConfig'
    $meetingPolicy = Get-TeamsPropertyValue -Object $evidence -Name 'MeetingPolicy'
    $appPermPolicy = Get-TeamsPropertyValue -Object $evidence -Name 'AppPermPolicy'
    $appSetupPolicy = Get-TeamsPropertyValue -Object $evidence -Name 'AppSetupPolicy'
    $teamsSettings = Get-TeamsPropertyValue -Object $evidence -Name 'TeamsSettings'

    $teamsClientConfigName = [string](& $getObjectName $teamsClientConfig)
    if ([string]::IsNullOrWhiteSpace($teamsClientConfigName)) {
        $teamsClientConfigName = 'Teams Client Configuration'
    }

    $externalAccessPolicyName = [string](& $getObjectName $externalAccessPolicy)
    if ([string]::IsNullOrWhiteSpace($externalAccessPolicyName)) {
        $externalAccessPolicyName = 'Tenant Federation Configuration'
    }

    $guestConfigName = [string](& $getObjectName $guestConfig)
    if ([string]::IsNullOrWhiteSpace($guestConfigName)) {
        $guestConfigName = 'Guest Messaging Configuration'
    }

    $meetingPolicyName = [string](& $getObjectName $meetingPolicy)
    if ([string]::IsNullOrWhiteSpace($meetingPolicyName)) {
        $meetingPolicyName = 'Global Meeting Policy'
    }

    $appPermPolicyName = [string](& $getObjectName $appPermPolicy)
    if ([string]::IsNullOrWhiteSpace($appPermPolicyName)) {
        $appPermPolicyName = 'Global App Permission Policy'
    }

    $appSetupPolicyName = [string](& $getObjectName $appSetupPolicy)
    if ([string]::IsNullOrWhiteSpace($appSetupPolicyName)) {
        $appSetupPolicyName = 'Global App Setup Policy'
    }

    $meetingConfigName = [string](& $getObjectName $teamsSettings)
    if ([string]::IsNullOrWhiteSpace($meetingConfigName)) {
        $meetingConfigName = 'Teams Meeting Configuration'
    }

    $allowFederatedUsers = ConvertTo-TeamsBooleanValue -Value (Get-TeamsPropertyValue -Object $externalAccessPolicy -Name 'AllowFederatedUsers') -Default $null
    $allowedDomains = @(Get-TeamsUniqueStrings -Items (Get-TeamsPropertyValue -Object $externalAccessPolicy -Name 'AllowedDomains'))
    $allowPublicUsers = ConvertTo-TeamsBooleanValue -Value (Get-TeamsPropertyValue -Object $externalAccessPolicy -Name 'AllowPublicUsers') -Default $null

    $allowGuestUser = ConvertTo-TeamsBooleanValue -Value (Get-TeamsPropertyValue -Object $teamsClientConfig -Name 'AllowGuestUser') -Default $null
    $allowBots = ConvertTo-TeamsBooleanValue -Value (Get-TeamsPropertyValue -Object $teamsClientConfig -Name 'AllowBots') -Default $null
    $allowConnectors = ConvertTo-TeamsBooleanValue -Value (Get-TeamsPropertyValue -Object $teamsClientConfig -Name 'AllowConnectors') -Default $null

    $allowAnonymousUsersToJoinMeeting = ConvertTo-TeamsBooleanValue -Value (Get-TeamsPropertyValue -Object $meetingPolicy -Name 'AllowAnonymousUsersToJoinMeeting') -Default $null
    $autoAdmittedUsers = [string](Get-TeamsPropertyValue -Object $meetingPolicy -Name 'AutoAdmittedUsers')
    $designatedPresenterRoleMode = [string](Get-TeamsPropertyValue -Object $meetingPolicy -Name 'DesignatedPresenterRoleMode')
    $allowCloudRecording = ConvertTo-TeamsBooleanValue -Value (Get-TeamsPropertyValue -Object $meetingPolicy -Name 'AllowCloudRecording') -Default $null
    $allowRecordingStorageOutsideRegion = ConvertTo-TeamsBooleanValue -Value (Get-TeamsPropertyValue -Object $meetingPolicy -Name 'AllowRecordingStorageOutsideRegion') -Default $null
    $allowExternalParticipantGiveRequestControl = ConvertTo-TeamsBooleanValue -Value (Get-TeamsPropertyValue -Object $meetingPolicy -Name 'AllowExternalParticipantGiveRequestControl') -Default $null
    $explicitRecordingConsent = ConvertTo-TeamsBooleanValue -Value (Get-TeamsPropertyValue -Object $meetingPolicy -Name 'ExplicitRecordingConsent') -Default $null

    $defaultCatalogAppsType = [string](Get-TeamsPropertyValue -Object $appPermPolicy -Name 'DefaultCatalogAppsType')
    $globalCatalogAppsType = [string](Get-TeamsPropertyValue -Object $appPermPolicy -Name 'GlobalCatalogAppsType')
    $privateCatalogAppsType = [string](Get-TeamsPropertyValue -Object $appPermPolicy -Name 'PrivateCatalogAppsType')

    $allowSideLoading = ConvertTo-TeamsBooleanValue -Value (Get-TeamsPropertyValue -Object $appSetupPolicy -Name 'AllowSideLoading') -Default $null

    $enableQos = ConvertTo-TeamsBooleanValue -Value (Get-TeamsPropertyValue -Object $teamsSettings -Name 'EnableQoS') -Default $null
    $meetingConfigurationSummary = [pscustomobject]@{
        EnableQoS                         = $enableQos
        ClientAudioPort                  = Get-TeamsPropertyValue -Object $teamsSettings -Name 'ClientAudioPort'
        ClientAudioPortRange             = Get-TeamsPropertyValue -Object $teamsSettings -Name 'ClientAudioPortRange'
        ClientVideoPort                  = Get-TeamsPropertyValue -Object $teamsSettings -Name 'ClientVideoPort'
        ClientVideoPortRange             = Get-TeamsPropertyValue -Object $teamsSettings -Name 'ClientVideoPortRange'
        ClientAppSharingPort             = Get-TeamsPropertyValue -Object $teamsSettings -Name 'ClientAppSharingPort'
        ClientAppSharingPortRange        = Get-TeamsPropertyValue -Object $teamsSettings -Name 'ClientAppSharingPortRange'
        ClientMediaPortRangeEnabled      = ConvertTo-TeamsBooleanValue -Value (Get-TeamsPropertyValue -Object $teamsSettings -Name 'ClientMediaPortRangeEnabled') -Default $null
    }

    $channelPolicyQuerySucceeded = $false
    $channelPolicyQueryError = ''
    $channelPolicyNames = @()
    $allowEmailIntoChannelValues = @()
    $channelPolicyDetails = @()
    $getChannelPolicyCommand = Get-Command -Name 'Get-CsTeamsChannelPolicy' -ErrorAction SilentlyContinue
    if ($getChannelPolicyCommand) {
        try {
            $channelPolicies = @()
            try {
                $channelPolicies = @(Get-CsTeamsChannelPolicy -Identity Global -ErrorAction Stop)
            }
            catch {
                $channelPolicies = @(Get-CsTeamsChannelPolicy -ErrorAction Stop)
            }

            foreach ($policy in @($channelPolicies)) {
                $policyName = [string](& $getObjectName $policy)
                if ([string]::IsNullOrWhiteSpace($policyName)) {
                    $policyName = 'Teams Channel Policy'
                }

                $allowEmailIntoChannel = ConvertTo-TeamsBooleanValue -Value (Get-TeamsPropertyValue -Object $policy -Name 'AllowEmailIntoChannel') -Default $null

                $channelPolicyDetails += [pscustomobject]@{
                    Name                 = $policyName
                    AllowEmailIntoChannel = $allowEmailIntoChannel
                }

                $channelPolicyNames += $policyName
                if ($null -ne $allowEmailIntoChannel) {
                    $allowEmailIntoChannelValues += [bool]$allowEmailIntoChannel
                }
            }

            $channelPolicyQuerySucceeded = $true
        }
        catch {
            $channelPolicyQueryError = [string]$_.Exception.Message
        }
    }
    else {
        $channelPolicyQueryError = 'Get-CsTeamsChannelPolicy cmdlet is unavailable.'
    }

    $teams001Status = if (-not $federationCollected) {
        'Review'
    }
    elseif ($allowFederatedUsers -eq $false) {
        'Passed'
    }
    elseif ($allowFederatedUsers -eq $true -and @($allowedDomains).Count -gt 0) {
        'Passed'
    }
    elseif ($allowFederatedUsers -eq $true -and @($allowedDomains).Count -eq 0) {
        'Failed'
    }
    else {
        'Review'
    }

    $findings += New-AssessmentFinding `
        -Id 'TEAMS-001' `
        -Title 'External access (federation) policy reviewed' `
        -Severity 'High' `
        -Status $teams001Status `
        -Evidence ([pscustomobject]@{
            FederationCollected = $federationCollected
            AllowFederatedUsers = $allowFederatedUsers
            AllowedDomainCount  = @($allowedDomains).Count
            AllowedDomains      = @($allowedDomains)
            AllowPublicUsers    = $allowPublicUsers
        }) `
        -WhyItMatters 'External federation defines which outside organizations can communicate with your users. Open federation broadens the collaboration boundary and makes it easier for unwanted external contact paths to persist.' `
        -RemediationKey 'TEAMS-001' `
        -Category 'Collaboration Security' `
        -AffectedObjects (Get-TeamsAffectedObjects -Items $(if ($teams001Status -eq 'Failed') { @('Open federation enabled — all external Teams domains permitted') } else { @($externalAccessPolicyName) })) `
        -Source 'Teams' `
        -ZeroTrustPillar 'Applications' `
        -ZeroTrustPrinciple 'Use Least Privilege' `
        -ScoreWeight 8

    $teams002Status = if (-not $clientConfigCollected) {
        'Review'
    }
    elseif ($allowGuestUser -eq $false) {
        'Passed'
    }
    else {
        'Review'
    }

    $findings += New-AssessmentFinding `
        -Id 'TEAMS-002' `
        -Title 'Guest access reviewed and scoped' `
        -Severity 'High' `
        -Status $teams002Status `
        -Evidence ([pscustomobject]@{
            ClientConfigCollected   = $clientConfigCollected
            GuestMessagingCollected = $guestMessagingCollected
            AllowGuestUser          = $allowGuestUser
            GuestMessagingConfig    = $guestConfig
        }) `
        -WhyItMatters 'Guest access opens collaboration to external identities that are outside your primary account lifecycle controls. It often has valid business value, but it still needs deliberate review and scope management.' `
        -RemediationKey 'TEAMS-002' `
        -Category 'Collaboration Security' `
        -AffectedObjects (Get-TeamsAffectedObjects -Items @($teamsClientConfigName, $guestConfigName)) `
        -Source 'Teams' `
        -ZeroTrustPillar 'Applications' `
        -ZeroTrustPrinciple 'Use Least Privilege' `
        -ScoreWeight 7

    $teams003Status = if (-not $meetingPolicyCollected) { 'Review' } elseif ($allowAnonymousUsersToJoinMeeting -eq $false) { 'Passed' } elseif ($allowAnonymousUsersToJoinMeeting -eq $true) { 'Failed' } else { 'Review' }
    $findings += New-AssessmentFinding `
        -Id 'TEAMS-003' `
        -Title 'Anonymous meeting join disabled' `
        -Severity 'High' `
        -Status $teams003Status `
        -Evidence ([pscustomobject]@{
            MeetingPolicyCollected            = $meetingPolicyCollected
            AllowAnonymousUsersToJoinMeeting  = $allowAnonymousUsersToJoinMeeting
        }) `
        -WhyItMatters 'Anonymous meeting join makes it easier for unverified participants to enter meetings without identity checks. Disabling it reduces exposure to opportunistic abuse and untracked attendance.' `
        -RemediationKey 'TEAMS-003' `
        -Category 'Collaboration Security' `
        -AffectedObjects (Get-TeamsAffectedObjects -Items @($meetingPolicyName)) `
        -Source 'Teams' `
        -ZeroTrustPillar 'Applications' `
        -ZeroTrustPrinciple 'Verify Explicitly' `
        -ScoreWeight 8

    $teams004Status = if (-not $meetingPolicyCollected) {
        'Review'
    }
    elseif ($autoAdmittedUsers -in @('EveryoneInCompanyExcludingGuests', 'OrganizerOnly', 'InvitedUsers')) {
        'Passed'
    }
    elseif ($autoAdmittedUsers -eq 'Everyone') {
        'Failed'
    }
    else {
        'Review'
    }

    $findings += New-AssessmentFinding `
        -Id 'TEAMS-004' `
        -Title 'Meeting lobby enabled for external and guest users' `
        -Severity 'High' `
        -Status $teams004Status `
        -Evidence ([pscustomobject]@{
            MeetingPolicyCollected = $meetingPolicyCollected
            AutoAdmittedUsers      = if ([string]::IsNullOrWhiteSpace($autoAdmittedUsers)) { $null } else { $autoAdmittedUsers }
        }) `
        -WhyItMatters 'Lobby controls add a verification step before outside participants are admitted to meetings. If everyone bypasses the lobby, organizers lose an important control point for meeting trust.' `
        -RemediationKey 'TEAMS-004' `
        -Category 'Collaboration Security' `
        -AffectedObjects (Get-TeamsAffectedObjects -Items @($meetingPolicyName)) `
        -Source 'Teams' `
        -ZeroTrustPillar 'Applications' `
        -ZeroTrustPrinciple 'Verify Explicitly' `
        -ScoreWeight 8

    $teams005Status = if (-not $meetingPolicyCollected) {
        'Review'
    }
    elseif ($designatedPresenterRoleMode -in @('OrganizerOnlyUserOverride', 'OrganizerOnly')) {
        'Passed'
    }
    else {
        'Review'
    }

    $findings += New-AssessmentFinding `
        -Id 'TEAMS-005' `
        -Title 'Who can present in meetings - restricted' `
        -Severity 'Medium' `
        -Status $teams005Status `
        -Evidence ([pscustomobject]@{
            MeetingPolicyCollected      = $meetingPolicyCollected
            DesignatedPresenterRoleMode = if ([string]::IsNullOrWhiteSpace($designatedPresenterRoleMode)) { $null } else { $designatedPresenterRoleMode }
        }) `
        -WhyItMatters 'Presenter rights influence who can share content and take control of the meeting experience. Restricting presenters reduces accidental disruption and malicious abuse during meetings.' `
        -RemediationKey 'TEAMS-005' `
        -Category 'Collaboration Security' `
        -AffectedObjects (Get-TeamsAffectedObjects -Items @($meetingPolicyName)) `
        -Source 'Teams' `
        -ZeroTrustPillar 'Applications' `
        -ZeroTrustPrinciple 'Use Least Privilege' `
        -ScoreWeight 5

    $findings += New-AssessmentFinding `
        -Id 'TEAMS-006' `
        -Title 'Recording permissions reviewed' `
        -Severity 'Medium' `
        -Status 'Review' `
        -Evidence ([pscustomobject]@{
            MeetingPolicyCollected               = $meetingPolicyCollected
            AllowCloudRecording                  = $allowCloudRecording
            AllowRecordingStorageOutsideRegion   = $allowRecordingStorageOutsideRegion
            ManualReviewRequired                 = $true
        }) `
        -WhyItMatters 'Recording settings affect where meeting content is stored and who can create durable copies of conversations. These controls need business context, so they should be reviewed rather than treated as universally safe or unsafe.' `
        -RemediationKey 'TEAMS-006' `
        -Category 'Collaboration Security' `
        -AffectedObjects (Get-TeamsAffectedObjects -Items @($meetingPolicyName)) `
        -Source 'Teams' `
        -ZeroTrustPillar 'Data' `
        -ZeroTrustPrinciple 'Use Least Privilege' `
        -ScoreWeight 5

    $teams007Status = if (-not $appPermPolicyCollected) {
        'Review'
    }
    elseif ($defaultCatalogAppsType -eq 'AllowedAppList') {
        'Passed'
    }
    elseif ($globalCatalogAppsType -eq 'AllBlocked') {
        'Passed'
    }
    else {
        'Review'
    }

    $findings += New-AssessmentFinding `
        -Id 'TEAMS-007' `
        -Title 'Third-party app access reviewed (app permission policy)' `
        -Severity 'Medium' `
        -Status $teams007Status `
        -Evidence ([pscustomobject]@{
            AppPermPolicyCollected = $appPermPolicyCollected
            DefaultCatalogAppsType = if ([string]::IsNullOrWhiteSpace($defaultCatalogAppsType)) { $null } else { $defaultCatalogAppsType }
            GlobalCatalogAppsType  = if ([string]::IsNullOrWhiteSpace($globalCatalogAppsType)) { $null } else { $globalCatalogAppsType }
            PrivateCatalogAppsType = if ([string]::IsNullOrWhiteSpace($privateCatalogAppsType)) { $null } else { $privateCatalogAppsType }
            AssessmentNote         = 'AllowedAppList is treated as the restrictive allowlist model for this check.'
        }) `
        -WhyItMatters 'Third-party Teams apps can expand access to messages, files, and identities through add-ons and integrations. A restrictive app permission model reduces the chance of unreviewed app exposure across the tenant.' `
        -RemediationKey 'TEAMS-007' `
        -Category 'Collaboration Security' `
        -AffectedObjects (Get-TeamsAffectedObjects -Items @($appPermPolicyName)) `
        -Source 'Teams' `
        -ZeroTrustPillar 'Applications' `
        -ZeroTrustPrinciple 'Use Least Privilege' `
        -ScoreWeight 6

    $teams008Status = if (-not $appSetupPolicyCollected) { 'Review' } elseif ($allowSideLoading -eq $false) { 'Passed' } else { 'Review' }
    $findings += New-AssessmentFinding `
        -Id 'TEAMS-008' `
        -Title 'Custom app uploads restricted' `
        -Severity 'Low' `
        -Status $teams008Status `
        -Evidence ([pscustomobject]@{
            AppSetupPolicyCollected = $appSetupPolicyCollected
            AllowSideLoading        = $allowSideLoading
        }) `
        -WhyItMatters 'Side-loading custom apps can bypass the normal review path for Teams applications and integrations. Restricting uploads helps keep app execution and permissions under tighter governance.' `
        -RemediationKey 'TEAMS-008' `
        -Category 'Collaboration Security' `
        -AffectedObjects (Get-TeamsAffectedObjects -Items @($appSetupPolicyName)) `
        -Source 'Teams' `
        -ZeroTrustPillar 'Applications' `
        -ZeroTrustPrinciple 'Use Least Privilege' `
        -ScoreWeight 3

    $findings += New-AssessmentFinding `
        -Id 'TEAMS-009' `
        -Title 'Bots and connectors reviewed' `
        -Severity 'Medium' `
        -Status 'Review' `
        -Evidence ([pscustomobject]@{
            ClientConfigCollected = $clientConfigCollected
            AllowBots             = $allowBots
            AllowConnectors       = $allowConnectors
        }) `
        -WhyItMatters 'Bots and connectors can be useful, but they also expand the automation and data-ingestion surface inside Teams. They should be reviewed with business context instead of assumed to be safe by default.' `
        -RemediationKey 'TEAMS-009' `
        -Category 'Collaboration Security' `
        -AffectedObjects (Get-TeamsAffectedObjects -Items @($teamsClientConfigName)) `
        -Source 'Teams' `
        -ZeroTrustPillar 'Applications' `
        -ZeroTrustPrinciple 'Use Least Privilege' `
        -ScoreWeight 5

    $teams010Status = if (-not $federationCollected) { 'Review' } elseif ($allowPublicUsers -eq $false) { 'Passed' } else { 'Review' }
    $findings += New-AssessmentFinding `
        -Id 'TEAMS-010' `
        -Title 'External chat with non-Teams users (Skype interop) disabled' `
        -Severity 'Medium' `
        -Status $teams010Status `
        -Evidence ([pscustomobject]@{
            FederationCollected = $federationCollected
            AllowPublicUsers    = $allowPublicUsers
        }) `
        -WhyItMatters 'Public-user interop widens the set of external identities that can reach your Teams users. Keeping it disabled reduces uncontrolled chat exposure across consumer or legacy communication boundaries.' `
        -RemediationKey 'TEAMS-010' `
        -Category 'Collaboration Security' `
        -AffectedObjects (Get-TeamsAffectedObjects -Items @($externalAccessPolicyName)) `
        -Source 'Teams' `
        -ZeroTrustPillar 'Applications' `
        -ZeroTrustPrinciple 'Use Least Privilege' `
        -ScoreWeight 5

    $findings += New-AssessmentFinding `
        -Id 'TEAMS-011' `
        -Title 'Meeting policy - external participants cannot start recording' `
        -Severity 'Medium' `
        -Status 'Review' `
        -Evidence ([pscustomobject]@{
            MeetingPolicyCollected                      = $meetingPolicyCollected
            AllowExternalParticipantGiveRequestControl = $allowExternalParticipantGiveRequestControl
            ExplicitRecordingConsent                   = $explicitRecordingConsent
            ManualReviewRequired                       = $true
        }) `
        -WhyItMatters 'Recording-related controls affect how meeting content can be captured and exposed to participants outside the organization. These settings need policy and legal context, so they should be reviewed explicitly.' `
        -RemediationKey 'TEAMS-011' `
        -Category 'Collaboration Security' `
        -AffectedObjects (Get-TeamsAffectedObjects -Items @($meetingPolicyName)) `
        -Source 'Teams' `
        -ZeroTrustPillar 'Data' `
        -ZeroTrustPrinciple 'Use Least Privilege' `
        -ScoreWeight 5

    $findings += New-AssessmentFinding `
        -Id 'TEAMS-012' `
        -Title 'Teams meeting channel email integration reviewed' `
        -Severity 'Low' `
        -Status 'Review' `
        -Evidence ([pscustomobject]@{
            MeetingConfigCollected   = $meetingConfigCollected
            MeetingConfiguration     = $meetingConfigurationSummary
            ChannelPolicyQueried     = $channelPolicyQuerySucceeded
            ChannelPolicyQueryError  = if ([string]::IsNullOrWhiteSpace($channelPolicyQueryError)) { $null } else { $channelPolicyQueryError }
            ChannelPolicies          = @($channelPolicyDetails)
            AllowEmailIntoChannel    = @($allowEmailIntoChannelValues)
            ManualReviewRequired     = $true
        }) `
        -WhyItMatters 'Channel email integration can create additional inbound content paths into Teams channels and connected workspaces. It is useful in some environments, but it still needs review to confirm it matches collaboration and security expectations.' `
        -RemediationKey 'TEAMS-012' `
        -Category 'Collaboration Security' `
        -AffectedObjects (Get-TeamsAffectedObjects -Items $(if (@($channelPolicyNames).Count -gt 0) { $channelPolicyNames } else { @($meetingConfigName) })) `
        -Source 'Teams' `
        -ZeroTrustPillar 'Applications' `
        -ZeroTrustPrinciple 'Use Least Privilege' `
        -ScoreWeight 3


    $collectorTimestampUtc = [string](Get-TeamsPropertyValue -Object $evidence -Name 'CollectionCompletedAtUtc')
    if ([string]::IsNullOrWhiteSpace($collectorTimestampUtc)) {
        $collectorTimestampUtc = [string](Get-TeamsPropertyValue -Object $evidence -Name 'CollectionStartedAtUtc')
    }
    $collectionWarnings = @(Get-TeamsUniqueStrings -Items (Get-TeamsPropertyValue -Object $evidence -Name 'CollectionWarnings'))

    $newFindingEvidenceMetadata = {
        param(
            [string]$EvidenceQuality,
            [string]$ScoreEligibility = '',
            [string]$CoverageState = '',
            [string]$EvidenceState = '',
            [string[]]$SourceCommands = @(),
            [string[]]$SourceApis = @(),
            [string[]]$ObjectIdentifiers = @(),
            [bool]$ManualReviewRequired = $false,
            [string]$ManualReviewNote = '',
            [bool]$IncompleteEvidence = $false,
            [AllowNull()][object[]]$CoverageFailures = @(),
            [AllowNull()][string[]]$CollectionWarnings = @(),
            [string]$CollectionTimestampUtc = ''
        )

        New-AssessmentEvidenceMetadata `
            -EvidenceQuality $EvidenceQuality `
            -ScoreEligibility $ScoreEligibility `
            -CoverageState $CoverageState `
            -EvidenceState $EvidenceState `
            -SourceCommands @(Get-TeamsUniqueStrings -Items $SourceCommands) `
            -SourceApis @(Get-TeamsUniqueStrings -Items $SourceApis) `
            -ObjectIdentifiers @(Get-TeamsUniqueStrings -Items $ObjectIdentifiers) `
            -ManualReviewRequired $ManualReviewRequired `
            -ManualReviewNote $ManualReviewNote `
            -IncompleteEvidence $IncompleteEvidence `
            -CoverageFailures @(Get-TeamsCleanArray -Items $CoverageFailures) `
            -CollectionWarnings $(if (@((Get-TeamsUniqueStrings -Items $CollectionWarnings)).Count -gt 0) { @(Get-TeamsUniqueStrings -Items $CollectionWarnings) } else { @($collectionWarnings) }) `
            -CollectionTimestampUtc $(if ([string]::IsNullOrWhiteSpace($CollectionTimestampUtc)) { $collectorTimestampUtc } else { $CollectionTimestampUtc })
    }

    $findingEvidenceMetadata = [ordered]@{
        'TEAMS-000' = & $newFindingEvidenceMetadata -EvidenceQuality 'IncompleteEvidence' -IncompleteEvidence $true -ManualReviewNote 'Teams PowerShell connection was unavailable, so Teams evidence could not be collected.'
        'TEAMS-001' = & $newFindingEvidenceMetadata -EvidenceQuality $(if (-not $federationCollected) { 'IncompleteEvidence' } else { 'DirectConfiguration' }) -SourceCommands @('Get-CsTenantFederationConfiguration') -ObjectIdentifiers @($externalAccessPolicyName) -IncompleteEvidence (-not $federationCollected)
        'TEAMS-002' = & $newFindingEvidenceMetadata -EvidenceQuality $(if (-not $clientConfigCollected -or ($allowGuestUser -eq $true -and -not $guestMessagingCollected)) { 'IncompleteEvidence' } elseif ($allowGuestUser -eq $true) { 'BusinessContextReview' } else { 'DirectConfiguration' }) -SourceCommands @('Get-CsTeamsClientConfiguration','Get-CsTeamsGuestMessagingConfiguration') -ObjectIdentifiers @($teamsClientConfigName,$guestConfigName) -ManualReviewRequired ($clientConfigCollected -and $allowGuestUser -eq $true) -ManualReviewNote 'Guest access should be reviewed together with guest messaging capabilities and governance expectations.' -IncompleteEvidence (-not $clientConfigCollected -or ($allowGuestUser -eq $true -and -not $guestMessagingCollected))
        'TEAMS-003' = & $newFindingEvidenceMetadata -EvidenceQuality $(if (-not $meetingPolicyCollected) { 'IncompleteEvidence' } else { 'DirectConfiguration' }) -SourceCommands @('Get-CsTeamsMeetingPolicy -Identity Global') -ObjectIdentifiers @($meetingPolicyName) -IncompleteEvidence (-not $meetingPolicyCollected)
        'TEAMS-004' = & $newFindingEvidenceMetadata -EvidenceQuality $(if (-not $meetingPolicyCollected) { 'IncompleteEvidence' } else { 'DirectConfiguration' }) -SourceCommands @('Get-CsTeamsMeetingPolicy -Identity Global') -ObjectIdentifiers @($meetingPolicyName) -IncompleteEvidence (-not $meetingPolicyCollected)
        'TEAMS-005' = & $newFindingEvidenceMetadata -EvidenceQuality $(if (-not $meetingPolicyCollected) { 'IncompleteEvidence' } else { 'DirectConfiguration' }) -SourceCommands @('Get-CsTeamsMeetingPolicy -Identity Global') -ObjectIdentifiers @($meetingPolicyName) -IncompleteEvidence (-not $meetingPolicyCollected)
        'TEAMS-006' = & $newFindingEvidenceMetadata -EvidenceQuality $(if (-not $meetingPolicyCollected) { 'IncompleteEvidence' } else { 'BusinessContextReview' }) -SourceCommands @('Get-CsTeamsMeetingPolicy -Identity Global') -ObjectIdentifiers @($meetingPolicyName) -ManualReviewRequired $meetingPolicyCollected -ManualReviewNote 'Recording settings are direct evidence, but acceptable values depend on legal, residency, and business requirements.' -IncompleteEvidence (-not $meetingPolicyCollected)
        'TEAMS-007' = & $newFindingEvidenceMetadata -EvidenceQuality $(if (-not $appPermPolicyCollected) { 'IncompleteEvidence' } else { 'DirectConfiguration' }) -SourceCommands @('Get-CsTeamsAppPermissionPolicy -Identity Global') -ObjectIdentifiers @($appPermPolicyName) -IncompleteEvidence (-not $appPermPolicyCollected)
        'TEAMS-008' = & $newFindingEvidenceMetadata -EvidenceQuality $(if (-not $appSetupPolicyCollected) { 'IncompleteEvidence' } else { 'DirectConfiguration' }) -SourceCommands @('Get-CsTeamsAppSetupPolicy -Identity Global') -ObjectIdentifiers @($appSetupPolicyName) -IncompleteEvidence (-not $appSetupPolicyCollected)
        'TEAMS-009' = & $newFindingEvidenceMetadata -EvidenceQuality $(if (-not $clientConfigCollected) { 'IncompleteEvidence' } else { 'BusinessContextReview' }) -SourceCommands @('Get-CsTeamsClientConfiguration') -ObjectIdentifiers @($teamsClientConfigName) -ManualReviewRequired $clientConfigCollected -ManualReviewNote 'Bots and connectors should be reviewed against the approved Teams integration surface for the tenant.' -IncompleteEvidence (-not $clientConfigCollected)
        'TEAMS-010' = & $newFindingEvidenceMetadata -EvidenceQuality $(if (-not $federationCollected) { 'IncompleteEvidence' } else { 'DirectConfiguration' }) -SourceCommands @('Get-CsTenantFederationConfiguration') -ObjectIdentifiers @($externalAccessPolicyName) -IncompleteEvidence (-not $federationCollected)
        'TEAMS-011' = & $newFindingEvidenceMetadata -EvidenceQuality $(if (-not $meetingPolicyCollected) { 'IncompleteEvidence' } else { 'BusinessContextReview' }) -SourceCommands @('Get-CsTeamsMeetingPolicy -Identity Global') -ObjectIdentifiers @($meetingPolicyName) -ManualReviewRequired $meetingPolicyCollected -ManualReviewNote 'External participant control and recording-consent settings should be validated against meeting governance requirements.' -IncompleteEvidence (-not $meetingPolicyCollected)
        'TEAMS-012' = & $newFindingEvidenceMetadata -EvidenceQuality 'ManualReview' -ScoreEligibility 'ManualReview' -CoverageState 'ManualReview' -EvidenceState $(if ($channelPolicyQuerySucceeded) { 'Collected' } else { 'Unavailable' }) -SourceCommands @('Get-CsTeamsMeetingConfiguration','Get-CsTeamsChannelPolicy') -ObjectIdentifiers $(if (@($channelPolicyNames).Count -gt 0) { $channelPolicyNames } else { @($meetingConfigName) }) -ManualReviewRequired $true -ManualReviewNote 'Channel email integration adds inbound email-to-channel paths and should be reviewed against collaboration policy and effective policy assignments.' -CollectionWarnings $(if (-not $channelPolicyQuerySucceeded) { @(Get-TeamsUniqueStrings -Items (@($collectionWarnings) + @($(if (-not [string]::IsNullOrWhiteSpace($channelPolicyQueryError)) { 'Teams channel email policy evidence was unavailable: ' + $channelPolicyQueryError } else { 'Teams channel email policy evidence was unavailable in this run and requires manual validation.' })))) } else { @($collectionWarnings) })
    }

    foreach ($finding in @($findings)) {
        $findingId = [string](Get-TeamsPropertyValue -Object $finding -Name 'Id')
        if ([string]::IsNullOrWhiteSpace($findingId) -or -not $findingEvidenceMetadata.Contains($findingId)) { continue }
        Set-AssessmentFindingMetadata -Finding $finding -Metadata $findingEvidenceMetadata[$findingId] | Out-Null
    }

    return @($findings)
}
