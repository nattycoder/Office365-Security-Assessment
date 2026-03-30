Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function ConvertTo-SPOObjectArray {
    [CmdletBinding()]
    param([AllowNull()]$InputObject)

    if ($null -eq $InputObject) {
        return @()
    }

    return @($InputObject)
}

function ConvertTo-SPOBooleanValue {
    [CmdletBinding()]
    param(
        [AllowNull()]$Value,
        [AllowNull()]$Default = $null
    )

    $values = @(
        ConvertTo-SPOObjectArray -InputObject $Value |
            Where-Object { $null -ne $_ }
    )

    if (@($values).Count -eq 0) {
        return $Default
    }

    if (@($values).Count -gt 1) {
        $recognized = @()
        foreach ($entry in @($values)) {
            $normalized = ConvertTo-SPOBooleanValue -Value $entry -Default $null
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

function Get-SPOCleanArray {
    [CmdletBinding()]
    param([AllowNull()]$Items)

    @(
        ConvertTo-SPOObjectArray -InputObject $Items |
            Where-Object { $null -ne $_ }
    )
}

function Get-SPOUniqueStrings {
    [CmdletBinding()]
    param([AllowNull()]$Items)

    @(
        (Get-SPOCleanArray -Items $Items) |
            Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } |
            ForEach-Object { [string]$_ } |
            Sort-Object -Unique
    )
}

function Get-SPOPropertyValue {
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

function Get-SPOAffectedObjects {
    [CmdletBinding()]
    param([AllowNull()]$Items)

    @(Get-SPOUniqueStrings -Items (Get-SPOCleanArray -Items $Items))
}

function Invoke-SPOCheck {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$Context
    )

    $findings = @()

    $connectedModules = Get-SPOPropertyValue -Object $Context -Name 'ConnectedModules'
    $sharePointOnlineState = Get-SPOPropertyValue -Object $connectedModules -Name 'SharePointOnline'
    $sharePointOnlineConnected = `
        (ConvertTo-SPOBooleanValue -Value $sharePointOnlineState -Default $false) -or
        (ConvertTo-SPOBooleanValue -Value (Get-SPOPropertyValue -Object $sharePointOnlineState -Name 'Connected') -Default $false)

    if (-not $sharePointOnlineConnected) {
        $finding = New-AssessmentFinding `
            -Id 'SPO-000' `
            -Title 'SharePoint Online module not connected' `
            -Severity 'Medium' `
            -Status 'Error' `
            -Evidence ([pscustomobject]@{
                Error = 'SharePoint Online PowerShell module was not connected. SPO checks were skipped.'
            }) `
            -WhyItMatters 'Without a SharePoint Online connection, all SPO security checks are skipped and coverage is incomplete.' `
            -RemediationKey 'SPO-000' `
            -Category 'Data Protection' `
            -AffectedObjects @() `
            -Source 'SPO' `
            -ZeroTrustPillar 'Data' `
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
            SPOCollected                      = $false
            SPOTenantCollected                = $false
            SiteListCollected                 = $false
            SensitivityLabelsCollected        = $false
            DlpPoliciesCollected              = $false
            AuditLogAccessible                = $false
            CollectionWarnings                = @(Get-SPOUniqueStrings -Items $Warnings)
            SPOTenant                         = $null
            SharingCapability                 = ''
            DefaultSharingLinkType            = ''
            RequireAnonymousLinksExpireInDays = $null
            ConditionalAccessPolicy           = ''
            DisallowInfectedFileDownload      = $null
            ExternalUserExpirationRequired    = $null
            ExternalUserExpireInDays          = $null
            SPOSites                          = @()
            SensitivityLabels                 = @()
            DlpPolicies                       = @()
            DlpCollectionNote                 = ''
        }
    }

    try {
        $evidence = Get-TargetedSPOEvidence -Context $Context
    }
    catch {
        $evidence = & $newEmptyEvidence @([string]$_.Exception.Message)
    }

    if ($null -eq $evidence) {
        $evidence = & $newEmptyEvidence @()
    }

    $getNullableInt = {
        param($Value)

        if ($null -eq $Value -or [string]::IsNullOrWhiteSpace([string]$Value)) {
            return $null
        }

        try {
            return [int]$Value
        }
        catch {
            return $null
        }
    }

    $getRoleMemberName = {
        param($Object)

        $name = [string](Get-SPOPropertyValue -Object $Object -Name 'userPrincipalName')
        if ([string]::IsNullOrWhiteSpace($name)) {
            $name = [string](Get-SPOPropertyValue -Object $Object -Name 'displayName')
        }

        if ([string]::IsNullOrWhiteSpace($name)) {
            $name = [string](Get-SPOPropertyValue -Object $Object -Name 'mail')
        }

        return $name
    }

    $getSharingReviewStatus = {
        param(
            [string]$Capability,
            [AllowNull()]$ExpiryDays
        )

        switch ([string]$Capability) {
            'Disabled' { return 'Passed' }
            'ExistingExternalUserSharingOnly' { return 'Passed' }
            'ExternalUserAndGuestSharing' { return 'Review' }
            'ExternalUserSharingOnly' {
                if ($null -eq $ExpiryDays -or [int]$ExpiryDays -eq 0) {
                    return 'Failed'
                }

                return 'Review'
            }
            default { return 'Review' }
        }
    }

    $spoTenantCollected = ConvertTo-SPOBooleanValue -Value (Get-SPOPropertyValue -Object $evidence -Name 'SPOTenantCollected') -Default $false
    $sensitivityLabelsCollected = ConvertTo-SPOBooleanValue -Value (Get-SPOPropertyValue -Object $evidence -Name 'SensitivityLabelsCollected') -Default $false
    $dlpPoliciesCollected = ConvertTo-SPOBooleanValue -Value (Get-SPOPropertyValue -Object $evidence -Name 'DlpPoliciesCollected') -Default $false
    $auditLogAccessible = ConvertTo-SPOBooleanValue -Value (Get-SPOPropertyValue -Object $evidence -Name 'AuditLogAccessible') -Default $false

    $spoTenant = Get-SPOPropertyValue -Object $evidence -Name 'SPOTenant'
    $sharingCapability = [string](Get-SPOPropertyValue -Object $evidence -Name 'SharingCapability')
    if ([string]::IsNullOrWhiteSpace($sharingCapability)) {
        $sharingCapability = [string](Get-SPOPropertyValue -Object $spoTenant -Name 'SharingCapability')
    }

    $defaultSharingLinkType = [string](Get-SPOPropertyValue -Object $evidence -Name 'DefaultSharingLinkType')
    if ([string]::IsNullOrWhiteSpace($defaultSharingLinkType)) {
        $defaultSharingLinkType = [string](Get-SPOPropertyValue -Object $spoTenant -Name 'DefaultSharingLinkType')
    }

    $requireAnonymousLinksExpireInDays = & $getNullableInt (Get-SPOPropertyValue -Object $evidence -Name 'RequireAnonymousLinksExpireInDays')
    if ($null -eq $requireAnonymousLinksExpireInDays) {
        $requireAnonymousLinksExpireInDays = & $getNullableInt (Get-SPOPropertyValue -Object $spoTenant -Name 'RequireAnonymousLinksExpireInDays')
    }

    $conditionalAccessPolicy = [string](Get-SPOPropertyValue -Object $evidence -Name 'ConditionalAccessPolicy')
    if ([string]::IsNullOrWhiteSpace($conditionalAccessPolicy)) {
        $conditionalAccessPolicy = [string](Get-SPOPropertyValue -Object $spoTenant -Name 'ConditionalAccessPolicy')
    }

    $disallowInfectedFileDownload = ConvertTo-SPOBooleanValue -Value (Get-SPOPropertyValue -Object $evidence -Name 'DisallowInfectedFileDownload') -Default $null
    if ($null -eq $disallowInfectedFileDownload) {
        $disallowInfectedFileDownload = ConvertTo-SPOBooleanValue -Value (Get-SPOPropertyValue -Object $spoTenant -Name 'DisallowInfectedFileDownload') -Default $null
    }

    $externalUserExpirationRequired = ConvertTo-SPOBooleanValue -Value (Get-SPOPropertyValue -Object $evidence -Name 'ExternalUserExpirationRequired') -Default $null
    if ($null -eq $externalUserExpirationRequired) {
        $externalUserExpirationRequired = ConvertTo-SPOBooleanValue -Value (Get-SPOPropertyValue -Object $spoTenant -Name 'ExternalUserExpirationRequired') -Default $null
    }

    $externalUserExpireInDays = & $getNullableInt (Get-SPOPropertyValue -Object $evidence -Name 'ExternalUserExpireInDays')
    if ($null -eq $externalUserExpireInDays) {
        $externalUserExpireInDays = & $getNullableInt (Get-SPOPropertyValue -Object $spoTenant -Name 'ExternalUserExpireInDays')
    }

    $odbSharingCapability = [string](Get-SPOPropertyValue -Object $spoTenant -Name 'ODBSharingCapability')
    if ([string]::IsNullOrWhiteSpace($odbSharingCapability)) {
        $odbSharingCapability = $sharingCapability
    }

    $storageQuota = Get-SPOPropertyValue -Object $spoTenant -Name 'StorageQuota'
    $sharingAllowedDomainList = @(Get-SPOUniqueStrings -Items (Get-SPOPropertyValue -Object $spoTenant -Name 'SharingAllowedDomainList'))
    $denyAddAndCustomizePages = Get-SPOPropertyValue -Object $spoTenant -Name 'DenyAddAndCustomizePages'

    $sensitivityLabels = @(Get-SPOCleanArray -Items (Get-SPOPropertyValue -Object $evidence -Name 'SensitivityLabels'))
    $activeSensitivityLabels = @($sensitivityLabels | Where-Object { ConvertTo-SPOBooleanValue -Value (Get-SPOPropertyValue -Object $_ -Name 'isActive') -Default $false })
    $activeSensitivityLabelNames = @(
        foreach ($label in @($activeSensitivityLabels)) {
            $name = [string](Get-SPOPropertyValue -Object $label -Name 'name')
            if (-not [string]::IsNullOrWhiteSpace($name)) {
                $name
            }
        }
    )

    $dlpPolicies = @(Get-SPOCleanArray -Items (Get-SPOPropertyValue -Object $evidence -Name 'DlpPolicies'))
    $dlpCollectionNote = [string](Get-SPOPropertyValue -Object $evidence -Name 'DlpCollectionNote')

    $spoAdminRoleQuerySucceeded = $false
    $spoAdminRoleQueryError = ''
    $spoAdminRoleNames = @()
    $spoAdminRoleMembers = @()
    $spoAdminRoleMemberSummaries = @()
    $nonDedicatedSpoAdminMembers = @()

    try {
        $spoAdminRoles = @(Invoke-GraphCollectionRequest -Uri "v1.0/directoryRoles?`$filter=roleTemplateId eq 'f28a1f50-f6e7-4571-818b-6a12f2af6b6c'")
        $spoAdminRoleNames = @(
            foreach ($role in @($spoAdminRoles)) {
                $roleName = [string](Get-SPOPropertyValue -Object $role -Name 'displayName')
                if (-not [string]::IsNullOrWhiteSpace($roleName)) {
                    $roleName
                }
            }
        )

        foreach ($role in @($spoAdminRoles)) {
            $roleId = [string](Get-SPOPropertyValue -Object $role -Name 'id')
            if ([string]::IsNullOrWhiteSpace($roleId)) {
                continue
            }

            $spoAdminRoleMembers += @(Invoke-GraphCollectionRequest -Uri ("v1.0/directoryRoles/{0}/members" -f $roleId))
        }

        $spoAdminRoleQuerySucceeded = $true
    }
    catch {
        $spoAdminRoleQueryError = [string]$_.Exception.Message
    }

    foreach ($member in @($spoAdminRoleMembers)) {
        $memberName = [string](& $getRoleMemberName $member)
        $memberUpn = [string](Get-SPOPropertyValue -Object $member -Name 'userPrincipalName')
        $memberPrefix = ''
        if (-not [string]::IsNullOrWhiteSpace($memberUpn) -and $memberUpn.Contains('@')) {
            $memberPrefix = $memberUpn.Split('@')[0]
        }
        elseif (-not [string]::IsNullOrWhiteSpace($memberUpn)) {
            $memberPrefix = $memberUpn
        }

        $looksDedicatedAdmin = $false
        if (-not [string]::IsNullOrWhiteSpace($memberPrefix)) {
            $looksDedicatedAdmin = $memberPrefix -match '(?i)(admin|svc|service|sa-|sa_|breakglass|bg-|bg_|priv)'
        }

        $summary = [pscustomobject]@{
            Name              = $memberName
            UserPrincipalName = if ([string]::IsNullOrWhiteSpace($memberUpn)) { $null } else { $memberUpn }
            Prefix            = if ([string]::IsNullOrWhiteSpace($memberPrefix)) { $null } else { $memberPrefix }
            LooksDedicated    = $looksDedicatedAdmin
        }

        $spoAdminRoleMemberSummaries += $summary
        if (-not [string]::IsNullOrWhiteSpace($memberUpn) -and -not $looksDedicatedAdmin) {
            $nonDedicatedSpoAdminMembers += $summary
        }
    }

    $spo001Status = if (-not $spoTenantCollected) { 'Review' } else { & $getSharingReviewStatus $sharingCapability $requireAnonymousLinksExpireInDays }
    $findings += New-AssessmentFinding `
        -Id 'SPO-001' `
        -Title 'External sharing level - tenant default' `
        -Severity 'High' `
        -Status $spo001Status `
        -Evidence ([pscustomobject]@{
            SPOTenantCollected                = $spoTenantCollected
            SharingCapability                 = if ([string]::IsNullOrWhiteSpace($sharingCapability)) { $null } else { $sharingCapability }
            RequireAnonymousLinksExpireInDays = $requireAnonymousLinksExpireInDays
        }) `
        -WhyItMatters 'Tenant-wide external sharing settings determine how broadly data can leave SharePoint Online. A wider default sharing posture increases the chance of accidental exposure and weakly governed guest access.' `
        -RemediationKey 'SPO-001' `
        -Category 'Data Protection' `
        -AffectedObjects @() `
        -Source 'SPO' `
        -ZeroTrustPillar 'Data' `
        -ZeroTrustPrinciple 'Use Least Privilege' `
        -ScoreWeight 8

    $spo002Status = if (-not $spoTenantCollected) {
        'Review'
    }
    elseif ($sharingCapability -in @('Disabled', 'ExistingExternalUserSharingOnly')) {
        'NotApplicable'
    }
    elseif ($null -ne $requireAnonymousLinksExpireInDays -and $requireAnonymousLinksExpireInDays -gt 0 -and $requireAnonymousLinksExpireInDays -le 30) {
        'Passed'
    }
    elseif ($null -ne $requireAnonymousLinksExpireInDays -and $requireAnonymousLinksExpireInDays -gt 30) {
        'Review'
    }
    elseif (($null -eq $requireAnonymousLinksExpireInDays -or $requireAnonymousLinksExpireInDays -eq 0) -and $sharingCapability -in @('ExternalUserSharingOnly', 'ExternalUserAndGuestSharing')) {
        'Failed'
    }
    else {
        'Review'
    }

    $findings += New-AssessmentFinding `
        -Id 'SPO-002' `
        -Title 'Anonymous (Anyone) link expiry enforced' `
        -Severity 'High' `
        -Status $spo002Status `
        -Evidence ([pscustomobject]@{
            SPOTenantCollected                = $spoTenantCollected
            SharingCapability                 = if ([string]::IsNullOrWhiteSpace($sharingCapability)) { $null } else { $sharingCapability }
            RequireAnonymousLinksExpireInDays = $requireAnonymousLinksExpireInDays
        }) `
        -WhyItMatters 'Expiry on broadly shared links limits how long an exposed URL remains usable after it is forwarded or leaked. Without expiry, anonymous access can persist far longer than intended.' `
        -RemediationKey 'SPO-002' `
        -Category 'Data Protection' `
        -AffectedObjects @() `
        -Source 'SPO' `
        -ZeroTrustPillar 'Data' `
        -ZeroTrustPrinciple 'Use Least Privilege' `
        -ScoreWeight 7 `
        -ScopeExcluded ($spo002Status -eq 'NotApplicable')

    $spo003Status = if (-not $spoTenantCollected) { 'Review' } elseif ($defaultSharingLinkType -in @('Internal', 'Direct')) { 'Passed' } elseif ($defaultSharingLinkType -eq 'AnonymousAccess') { 'Failed' } else { 'Review' }
    $findings += New-AssessmentFinding `
        -Id 'SPO-003' `
        -Title 'Default sharing link type is not Anyone' `
        -Severity 'Medium' `
        -Status $spo003Status `
        -Evidence ([pscustomobject]@{
            SPOTenantCollected     = $spoTenantCollected
            DefaultSharingLinkType = if ([string]::IsNullOrWhiteSpace($defaultSharingLinkType)) { $null } else { $defaultSharingLinkType }
        }) `
        -WhyItMatters 'The default link type shapes user behavior during everyday sharing. If the default starts at anonymous access, it becomes easier for users to share content more broadly than intended.' `
        -RemediationKey 'SPO-003' `
        -Category 'Data Protection' `
        -AffectedObjects @() `
        -Source 'SPO' `
        -ZeroTrustPillar 'Data' `
        -ZeroTrustPrinciple 'Use Least Privilege' `
        -ScoreWeight 5

    $spo004Status = if (-not $spoTenantCollected) { 'Review' } elseif ($conditionalAccessPolicy -in @('AllowLimitedAccess', 'BlockAccess')) { 'Passed' } else { 'Review' }
    $findings += New-AssessmentFinding `
        -Id 'SPO-004' `
        -Title 'Unmanaged device access policy configured' `
        -Severity 'Medium' `
        -Status $spo004Status `
        -Evidence ([pscustomobject]@{
            SPOTenantCollected      = $spoTenantCollected
            ConditionalAccessPolicy = if ([string]::IsNullOrWhiteSpace($conditionalAccessPolicy)) { $null } else { $conditionalAccessPolicy }
        }) `
        -WhyItMatters 'Unmanaged device restrictions reduce the chance of sensitive SharePoint data being downloaded to untrusted endpoints. Without them, browser sessions from unmanaged devices may expose more data than necessary.' `
        -RemediationKey 'SPO-004' `
        -Category 'Data Protection' `
        -AffectedObjects @() `
        -Source 'SPO' `
        -ZeroTrustPillar 'Devices' `
        -ZeroTrustPrinciple 'Verify Explicitly' `
        -ScoreWeight 6

    $findings += New-AssessmentFinding `
        -Id 'SPO-005' `
        -Title 'SharePoint Online admin role scoped to dedicated accounts' `
        -Severity 'High' `
        -Status 'Review' `
        -Evidence ([pscustomobject]@{
            ManualReviewRequired   = $true
            QuerySucceeded         = $spoAdminRoleQuerySucceeded
            QueryError             = if ([string]::IsNullOrWhiteSpace($spoAdminRoleQueryError)) { $null } else { $spoAdminRoleQueryError }
            RoleNames              = @($spoAdminRoleNames)
            MemberCount            = @($spoAdminRoleMemberSummaries).Count
            Members                = @($spoAdminRoleMemberSummaries)
            NonDedicatedMembers    = @($nonDedicatedSpoAdminMembers)
        }) `
        -WhyItMatters 'SharePoint administrative rights should be limited to dedicated privileged accounts with stronger monitoring and controls. Reviewing role membership helps catch everyday user accounts that were granted high privilege.' `
        -RemediationKey 'SPO-005' `
        -Category 'Data Protection' `
        -AffectedObjects (Get-SPOAffectedObjects -Items $(if (@($nonDedicatedSpoAdminMembers).Count -gt 0) { @($nonDedicatedSpoAdminMembers | ForEach-Object { $_.Name }) } else { $spoAdminRoleNames })) `
        -Source 'SPO' `
        -ZeroTrustPillar 'Applications' `
        -ZeroTrustPrinciple 'Use Least Privilege' `
        -ScoreWeight 7

    $spo006Status = if (-not $spoTenantCollected) { 'Review' } elseif ($disallowInfectedFileDownload -eq $true) { 'Passed' } elseif ($disallowInfectedFileDownload -eq $false) { 'Failed' } else { 'Review' }
    $findings += New-AssessmentFinding `
        -Id 'SPO-006' `
        -Title 'Infected file download blocked' `
        -Severity 'Medium' `
        -Status $spo006Status `
        -Evidence ([pscustomobject]@{
            SPOTenantCollected           = $spoTenantCollected
            DisallowInfectedFileDownload = $disallowInfectedFileDownload
        }) `
        -WhyItMatters 'Blocking infected file downloads prevents users from pulling known-malicious content out of SharePoint and OneDrive. If downloads are allowed, malware can move from cloud storage back onto endpoints.' `
        -RemediationKey 'SPO-006' `
        -Category 'Data Protection' `
        -AffectedObjects @() `
        -Source 'SPO' `
        -ZeroTrustPillar 'Data' `
        -ZeroTrustPrinciple 'Assume Breach' `
        -ScoreWeight 5

    $findings += New-AssessmentFinding `
        -Id 'SPO-007' `
        -Title 'Versioning / ransomware recovery capability' `
        -Severity 'Medium' `
        -Status 'Review' `
        -Evidence ([pscustomobject]@{
            ManualReviewRequired = $true
            Note                 = 'Verify that versioning is enabled on all document libraries. SharePoint tenant-level versioning defaults cannot be confirmed via this API alone.'
        }) `
        -WhyItMatters 'Library versioning helps recover from ransomware, malicious overwrites, and user error. Because it is enforced at the library level, tenant admins still need to validate coverage across important sites.' `
        -RemediationKey 'SPO-007' `
        -Category 'Data Protection' `
        -AffectedObjects @() `
        -Source 'SPO' `
        -ZeroTrustPillar 'Data' `
        -ZeroTrustPrinciple 'Assume Breach' `
        -ScoreWeight 5

    $spo008Status = if (-not $spoTenantCollected) { 'Review' } elseif ($externalUserExpirationRequired -eq $true -and $null -ne $externalUserExpireInDays -and $externalUserExpireInDays -gt 0) { 'Passed' } elseif ($externalUserExpirationRequired -eq $false) { 'Failed' } else { 'Review' }
    $findings += New-AssessmentFinding `
        -Id 'SPO-008' `
        -Title 'Guest access expiry configured' `
        -Severity 'Medium' `
        -Status $spo008Status `
        -Evidence ([pscustomobject]@{
            SPOTenantCollected             = $spoTenantCollected
            ExternalUserExpirationRequired = $externalUserExpirationRequired
            ExternalUserExpireInDays       = $externalUserExpireInDays
        }) `
        -WhyItMatters 'Guest access expiry helps prevent old external accounts from retaining access indefinitely after a project ends. Without it, external collaboration access tends to accumulate and become harder to govern.' `
        -RemediationKey 'SPO-008' `
        -Category 'Data Protection' `
        -AffectedObjects @() `
        -Source 'SPO' `
        -ZeroTrustPillar 'Data' `
        -ZeroTrustPrinciple 'Use Least Privilege' `
        -ScoreWeight 5

    $spo009Status = if (-not $spoTenantCollected) { 'Review' } else { & $getSharingReviewStatus $odbSharingCapability $requireAnonymousLinksExpireInDays }
    $findings += New-AssessmentFinding `
        -Id 'SPO-009' `
        -Title 'OneDrive external sharing level' `
        -Severity 'High' `
        -Status $spo009Status `
        -Evidence ([pscustomobject]@{
            SPOTenantCollected                = $spoTenantCollected
            ODBSharingCapability              = if ([string]::IsNullOrWhiteSpace([string](Get-SPOPropertyValue -Object $spoTenant -Name 'ODBSharingCapability'))) { $null } else { [string](Get-SPOPropertyValue -Object $spoTenant -Name 'ODBSharingCapability') }
            EffectiveODBSharingCapability     = if ([string]::IsNullOrWhiteSpace($odbSharingCapability)) { $null } else { $odbSharingCapability }
            RequireAnonymousLinksExpireInDays = $requireAnonymousLinksExpireInDays
        }) `
        -WhyItMatters 'OneDrive frequently contains user-owned working files and sensitive drafts that are easy to overshare. A broader OneDrive sharing posture increases the likelihood of uncontrolled external exposure.' `
        -RemediationKey 'SPO-009' `
        -Category 'Data Protection' `
        -AffectedObjects @() `
        -Source 'SPO' `
        -ZeroTrustPillar 'Data' `
        -ZeroTrustPrinciple 'Use Least Privilege' `
        -ScoreWeight 7

    $spo010Status = if ($auditLogAccessible) { 'Passed' } else { 'Review' }
    $findings += New-AssessmentFinding `
        -Id 'SPO-010' `
        -Title 'SharePoint audit log accessible' `
        -Severity 'Medium' `
        -Status $spo010Status `
        -Evidence ([pscustomobject]@{
            AuditLogAccessible = $auditLogAccessible
        }) `
        -WhyItMatters 'If audit log data is accessible, defenders can validate that SharePoint activity is queryable during investigations. If it is not, response teams may lack timely visibility into access and file events.' `
        -RemediationKey 'SPO-010' `
        -Category 'Data Protection' `
        -AffectedObjects @() `
        -Source 'SPO' `
        -ZeroTrustPillar 'Data' `
        -ZeroTrustPrinciple 'Assume Breach' `
        -ScoreWeight 5

    $spo011Status = if (-not $sensitivityLabelsCollected) { 'Review' } elseif (@($activeSensitivityLabels).Count -gt 0) { 'Passed' } else { 'Review' }
    $findings += New-AssessmentFinding `
        -Id 'SPO-011' `
        -Title 'Sensitivity labels applied to SharePoint sites' `
        -Severity 'Medium' `
        -Status $spo011Status `
        -Evidence ([pscustomobject]@{
            SensitivityLabelsCollected = $sensitivityLabelsCollected
            ActiveLabelCount           = @($activeSensitivityLabels).Count
            ActiveLabels               = @($activeSensitivityLabelNames)
        }) `
        -WhyItMatters 'Sensitivity labels help enforce consistent protection and governance for content stored in SharePoint. If no active labels exist, classification and downstream protection controls are usually weaker or inconsistent.' `
        -RemediationKey 'SPO-011' `
        -Category 'Data Protection' `
        -AffectedObjects (Get-SPOAffectedObjects -Items $activeSensitivityLabelNames) `
        -Source 'SPO' `
        -ZeroTrustPillar 'Data' `
        -ZeroTrustPrinciple 'Use Least Privilege' `
        -ScoreWeight 5

    $findings += New-AssessmentFinding `
        -Id 'SPO-012' `
        -Title 'Custom script execution disabled on sites' `
        -Severity 'Low' `
        -Status 'Review' `
        -Evidence ([pscustomobject]@{
            SPOTenantCollected     = $spoTenantCollected
            DenyAddAndCustomizePages = $denyAddAndCustomizePages
            ManualReviewRequired   = $true
            Note                   = 'Verify that DenyAddAndCustomizePages is enabled on sensitive sites. This cannot be confirmed at the tenant level alone.'
        }) `
        -WhyItMatters 'Custom script can expand attack surface and weaken site hardening on sensitive SharePoint workloads. Site-level validation is still needed because tenant defaults alone do not guarantee safe coverage everywhere.' `
        -RemediationKey 'SPO-012' `
        -Category 'Data Protection' `
        -AffectedObjects @() `
        -Source 'SPO' `
        -ZeroTrustPillar 'Data' `
        -ZeroTrustPrinciple 'Assume Breach' `
        -ScoreWeight 3

    $findings += New-AssessmentFinding `
        -Id 'SPO-013' `
        -Title 'Storage quota and site creation controls' `
        -Severity 'Low' `
        -Status 'Review' `
        -Evidence ([pscustomobject]@{
            SPOTenantCollected      = $spoTenantCollected
            StorageQuota            = $storageQuota
            SharingAllowedDomainList = @($sharingAllowedDomainList)
            ManualReviewRequired    = $true
        }) `
        -WhyItMatters 'Storage quota and site creation controls influence how quickly data sprawl and shadow collaboration can grow. These settings are business-dependent, so they should be reviewed against governance requirements instead of assumed secure by default.' `
        -RemediationKey 'SPO-013' `
        -Category 'Data Protection' `
        -AffectedObjects @() `
        -Source 'SPO' `
        -ZeroTrustPillar 'Data' `
        -ZeroTrustPrinciple 'Use Least Privilege' `
        -ScoreWeight 2

    $findings += New-AssessmentFinding `
        -Id 'SPO-014' `
        -Title 'Legacy authentication blocked for SharePoint' `
        -Severity 'High' `
        -Status 'Review' `
        -Evidence ([pscustomobject]@{
            ConnectedModules      = $connectedModules
            ManualReviewRequired  = $true
            Note                  = 'SharePoint legacy authentication blocking is enforced via Conditional Access policy. Verify a CAP blocks legacy auth for SharePoint workload.'
        }) `
        -WhyItMatters 'Legacy authentication bypasses stronger conditional access decisions and is commonly abused in password attacks. Because SharePoint relies on Conditional Access for this control, the workload still needs explicit cross-workload validation.' `
        -RemediationKey 'SPO-014' `
        -Category 'Data Protection' `
        -AffectedObjects @() `
        -Source 'SPO' `
        -ZeroTrustPillar 'Network' `
        -ZeroTrustPrinciple 'Verify Explicitly' `
        -ScoreWeight 8

    $findings += New-AssessmentFinding `
        -Id 'SPO-015' `
        -Title 'DLP policy covers SharePoint workload' `
        -Severity 'High' `
        -Status 'Review' `
        -Evidence ([pscustomobject]@{
            DlpPoliciesCollected = $dlpPoliciesCollected
            DlpPolicyCount       = @($dlpPolicies).Count
            DlpCollectionNote    = if ([string]::IsNullOrWhiteSpace($dlpCollectionNote)) { $null } else { $dlpCollectionNote }
            ManualReviewRequired = $true
        }) `
        -WhyItMatters 'Data loss prevention for SharePoint helps stop sensitive content from being overshared or mishandled in collaboration workflows. Full validation requires compliance-side policy inspection, so this check stays advisory until that evidence is collected.' `
        -RemediationKey 'SPO-015' `
        -Category 'Data Protection' `
        -AffectedObjects @() `
        -Source 'SPO' `
        -ZeroTrustPillar 'Data' `
        -ZeroTrustPrinciple 'Use Least Privilege' `
        -ScoreWeight 7


    $collectorTimestampUtc = [string](Get-SPOPropertyValue -Object $evidence -Name 'CollectionCompletedAtUtc')
    if ([string]::IsNullOrWhiteSpace($collectorTimestampUtc)) {
        $collectorTimestampUtc = [string](Get-SPOPropertyValue -Object $evidence -Name 'CollectionStartedAtUtc')
    }
    $collectionWarnings = @(Get-SPOUniqueStrings -Items (Get-SPOPropertyValue -Object $evidence -Name 'CollectionWarnings'))
    $siteListCollected = ConvertTo-SPOBooleanValue -Value (Get-SPOPropertyValue -Object $evidence -Name 'SiteListCollected') -Default $false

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
            -SourceCommands @(Get-SPOUniqueStrings -Items $SourceCommands) `
            -SourceApis @(Get-SPOUniqueStrings -Items $SourceApis) `
            -ObjectIdentifiers @(Get-SPOUniqueStrings -Items $ObjectIdentifiers) `
            -ManualReviewRequired $ManualReviewRequired `
            -ManualReviewNote $ManualReviewNote `
            -IncompleteEvidence $IncompleteEvidence `
            -CoverageFailures @(Get-SPOCleanArray -Items $CoverageFailures) `
            -CollectionWarnings $(if (@((Get-SPOUniqueStrings -Items $CollectionWarnings)).Count -gt 0) { @(Get-SPOUniqueStrings -Items $CollectionWarnings) } else { @($collectionWarnings) }) `
            -CollectionTimestampUtc $(if ([string]::IsNullOrWhiteSpace($CollectionTimestampUtc)) { $collectorTimestampUtc } else { $CollectionTimestampUtc })
    }

    $siteInventoryCoverageIncomplete = (-not $siteListCollected)
    $findingEvidenceMetadata = [ordered]@{
        'SPO-000' = & $newFindingEvidenceMetadata -EvidenceQuality 'IncompleteEvidence' -IncompleteEvidence $true -ManualReviewNote 'SharePoint Online connection was unavailable, so SPO evidence could not be collected.'
        'SPO-001' = & $newFindingEvidenceMetadata -EvidenceQuality $(if (-not $spoTenantCollected) { 'IncompleteEvidence' } else { 'DirectConfiguration' }) -SourceCommands @('Get-SPOTenant') -ObjectIdentifiers @('SPOTenant') -IncompleteEvidence (-not $spoTenantCollected)
        'SPO-002' = & $newFindingEvidenceMetadata -EvidenceQuality $(if (-not $spoTenantCollected) { 'IncompleteEvidence' } else { 'DirectConfiguration' }) -SourceCommands @('Get-SPOTenant') -ObjectIdentifiers @('SPOTenant') -IncompleteEvidence (-not $spoTenantCollected)
        'SPO-003' = & $newFindingEvidenceMetadata -EvidenceQuality $(if (-not $spoTenantCollected) { 'IncompleteEvidence' } else { 'DirectConfiguration' }) -SourceCommands @('Get-SPOTenant') -ObjectIdentifiers @('SPOTenant') -IncompleteEvidence (-not $spoTenantCollected)
        'SPO-004' = & $newFindingEvidenceMetadata -EvidenceQuality $(if (-not $spoTenantCollected) { 'IncompleteEvidence' } else { 'DirectConfiguration' }) -SourceCommands @('Get-SPOTenant') -ObjectIdentifiers @('SPOTenant') -IncompleteEvidence (-not $spoTenantCollected)
        'SPO-005' = & $newFindingEvidenceMetadata -EvidenceQuality 'ManualReview' -ScoreEligibility 'ManualReview' -CoverageState 'ManualReview' -EvidenceState $(if ($spoAdminRoleQuerySucceeded) { 'Collected' } else { 'Unavailable' }) -SourceCommands @("Invoke-GraphCollectionRequest v1.0/directoryRoles?`$filter=roleTemplateId eq 'f28a1f50-f6e7-4571-818b-6a12f2af6b6c'",'Invoke-GraphCollectionRequest v1.0/directoryRoles/{id}/members') -ObjectIdentifiers $(if (@($nonDedicatedSpoAdminMembers).Count -gt 0) { @($nonDedicatedSpoAdminMembers | ForEach-Object { $_.UserPrincipalName }) } else { $spoAdminRoleNames }) -ManualReviewRequired $true -ManualReviewNote 'Dedicated admin validation is heuristic here and should be confirmed through identity governance and privileged-access review, not just naming conventions.' -CollectionWarnings $(if (-not $spoAdminRoleQuerySucceeded) { @(Get-SPOUniqueStrings -Items (@($collectionWarnings) + @($(if (-not [string]::IsNullOrWhiteSpace($spoAdminRoleQueryError)) { 'SharePoint admin role review evidence was unavailable: ' + $spoAdminRoleQueryError } else { 'SharePoint admin role review evidence was unavailable in this run and requires manual validation.' })))) } else { @($collectionWarnings) })
        'SPO-006' = & $newFindingEvidenceMetadata -EvidenceQuality $(if (-not $spoTenantCollected) { 'IncompleteEvidence' } else { 'DirectConfiguration' }) -SourceCommands @('Get-SPOTenant') -ObjectIdentifiers @('SPOTenant') -IncompleteEvidence (-not $spoTenantCollected)
        'SPO-007' = & $newFindingEvidenceMetadata -EvidenceQuality $(if ((-not $siteListCollected) -or $siteInventoryCoverageIncomplete) { 'IncompleteEvidence' } else { 'DirectConfiguration' }) -SourceCommands @('Get-SPOSite') -ObjectIdentifiers @('SPOSites') -IncompleteEvidence (-not $siteListCollected)
        'SPO-008' = & $newFindingEvidenceMetadata -EvidenceQuality $(if (-not $spoTenantCollected) { 'IncompleteEvidence' } else { 'DirectConfiguration' }) -SourceCommands @('Get-SPOTenant') -ObjectIdentifiers @('SPOTenant') -IncompleteEvidence (-not $spoTenantCollected)
        'SPO-009' = & $newFindingEvidenceMetadata -EvidenceQuality $(if (-not $spoTenantCollected) { 'IncompleteEvidence' } else { 'DirectConfiguration' }) -SourceCommands @('Get-SPOTenant') -ObjectIdentifiers @('SPOTenant') -IncompleteEvidence (-not $spoTenantCollected)
        'SPO-010' = & $newFindingEvidenceMetadata -EvidenceQuality 'BusinessContextReview' -SourceCommands @('Unified audit log access validation') -ObjectIdentifiers @('AuditLog') -ManualReviewRequired $true -ManualReviewNote 'Audit log access should be confirmed with the organization''s investigation workflow and available compliance tooling.'
        'SPO-011' = & $newFindingEvidenceMetadata -EvidenceQuality 'ManualReview' -ScoreEligibility 'ManualReview' -CoverageState 'ManualReview' -EvidenceState $(if ($sensitivityLabelsCollected) { 'Collected' } else { 'Unavailable' }) -SourceCommands @('Sensitivity label review') -ObjectIdentifiers $activeSensitivityLabelNames -ManualReviewRequired $true -ManualReviewNote 'Sensitivity label coverage for SharePoint should be validated directly in Microsoft Purview and SharePoint because tenant-wide label visibility is not a stable hard-control surface here.' -CollectionWarnings $(if (-not $sensitivityLabelsCollected) { @(Get-SPOUniqueStrings -Items (@($collectionWarnings) + @('Sensitivity label evidence was unavailable in this run; validate label publication and SharePoint label enablement directly in Microsoft Purview.'))) } else { @($collectionWarnings) })
        'SPO-012' = & $newFindingEvidenceMetadata -EvidenceQuality $(if ((-not $spoTenantCollected) -or $siteInventoryCoverageIncomplete) { 'IncompleteEvidence' } else { 'ManualReview' }) -SourceCommands @('Get-SPOTenant','Get-SPOSite') -ObjectIdentifiers @('SPOTenant','SPOSites') -ManualReviewRequired ($spoTenantCollected -and -not $siteInventoryCoverageIncomplete) -ManualReviewNote 'Tenant defaults are not sufficient evidence for site-level custom-script posture. Review sensitive sites directly.' -IncompleteEvidence ((-not $spoTenantCollected) -or $siteInventoryCoverageIncomplete)
        'SPO-013' = & $newFindingEvidenceMetadata -EvidenceQuality $(if (-not $spoTenantCollected) { 'IncompleteEvidence' } else { 'BusinessContextReview' }) -SourceCommands @('Get-SPOTenant') -ObjectIdentifiers @('SPOTenant') -ManualReviewRequired $spoTenantCollected -ManualReviewNote 'Storage quota sizing and site creation rights should be reviewed against governance requirements.' -IncompleteEvidence (-not $spoTenantCollected)
        'SPO-014' = & $newFindingEvidenceMetadata -EvidenceQuality 'ManualReview' -SourceCommands @('Conditional Access policy review for SharePoint Online legacy authentication') -ObjectIdentifiers @('ConditionalAccessPolicy') -ManualReviewRequired $true -ManualReviewNote 'This control depends on Conditional Access evaluation outside the SPO engine.'
        'SPO-015' = & $newFindingEvidenceMetadata -EvidenceQuality 'ManualReview' -ScoreEligibility 'ManualReview' -CoverageState 'ManualReview' -EvidenceState $(if ($dlpPoliciesCollected) { 'Collected' } else { 'Unavailable' }) -SourceCommands @('DLP policy review for SharePoint workload') -ObjectIdentifiers $(if (@($dlpPolicies).Count -gt 0) { @($dlpPolicies | ForEach-Object { [string](Get-SPOPropertyValue -Object $_ -Name 'Name') }) } else { @('DlpPolicies') }) -ManualReviewRequired $true -ManualReviewNote 'Authoritative DLP validation requires compliance-plane evidence.' -CollectionWarnings $(if (-not $dlpPoliciesCollected) { @(Get-SPOUniqueStrings -Items (@($collectionWarnings) + @($(if (-not [string]::IsNullOrWhiteSpace($dlpCollectionNote)) { $dlpCollectionNote } else { 'SharePoint and OneDrive DLP coverage could not be confirmed automatically in this run.' })))) } else { @($collectionWarnings) })
    }

    foreach ($finding in @($findings)) {
        $findingId = [string](Get-SPOPropertyValue -Object $finding -Name 'Id')
        if ([string]::IsNullOrWhiteSpace($findingId) -or -not $findingEvidenceMetadata.Contains($findingId)) { continue }
        Set-AssessmentFindingMetadata -Finding $finding -Metadata $findingEvidenceMetadata[$findingId] | Out-Null
    }

    return @($findings)
}
