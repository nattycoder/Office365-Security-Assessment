Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function ConvertTo-EXOObjectArray {
    [CmdletBinding()]
    param([AllowNull()]$InputObject)

    if ($null -eq $InputObject) {
        return @()
    }

    return @($InputObject)
}

function ConvertTo-EXOBooleanValue {
    [CmdletBinding()]
    param(
        [AllowNull()]$Value,
        [AllowNull()]$Default = $null
    )

    $values = @(
        ConvertTo-EXOObjectArray -InputObject $Value |
            Where-Object { $null -ne $_ }
    )

    if (@($values).Count -eq 0) {
        return $Default
    }

    if (@($values).Count -gt 1) {
        $recognized = @()
        foreach ($entry in @($values)) {
            $normalized = ConvertTo-EXOBooleanValue -Value $entry -Default $null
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

function Get-EXOCleanArray {
    [CmdletBinding()]
    param([AllowNull()]$Items)

    @(
        ConvertTo-EXOObjectArray -InputObject $Items |
            Where-Object { $null -ne $_ }
    )
}

function Get-EXOUniqueStrings {
    [CmdletBinding()]
    param([AllowNull()]$Items)

    @(
        (Get-EXOCleanArray -Items $Items) |
            Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } |
            ForEach-Object { [string]$_ } |
            Sort-Object -Unique
    )
}

function Get-EXOPropertyValue {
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

function Get-EXOAffectedObjects {
    [CmdletBinding()]
    param([AllowNull()]$Items)

    @(Get-EXOUniqueStrings -Items (Get-EXOCleanArray -Items $Items))
}

function Invoke-EXOCheck {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$Context
    )

    $findings = @()

    $newEmptyEvidence = {
        param([string[]]$Warnings)

        [pscustomobject][ordered]@{
            EXOCollected               = $false
            AntiPhishCollected         = $false
            ContentFilterCollected     = $false
            SafeLinksCollected         = $false
            SafeAttachmentsCollected   = $false
            DkimCollected              = $false
            OrgConfigCollected         = $false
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
            CollectionWarnings         = @(Get-EXOUniqueStrings -Items $Warnings)
            AntiPhishPolicies          = @()
            ContentFilterPolicies      = @()
            SafeLinksPolicy            = @()
            SafeAttachmentsPolicy      = @()
            DkimConfig                 = @()
            OrgConfig                  = $null
            AuthPolicies               = @()
            RemoteDomains              = @()
            InboundConnectors          = @()
            AdminAuditConfig           = $null
            TransportConfig            = $null
            TransportRules             = @()
            OutboundSpamPolicy         = @()
            QuarantinePolicies         = @()
            MailSecGroups              = @()
            AllUsers                   = @()
        }
    }

    try {
        $evidence = Get-TargetedEXOEvidence -Context $Context
    }
    catch {
        $evidence = & $newEmptyEvidence @([string]$_.Exception.Message)
    }

    if ($null -eq $evidence) {
        $evidence = & $newEmptyEvidence @()
    }

    $getObjectName = {
        param($Object)

        $name = [string](Get-EXOPropertyValue -Object $Object -Name 'Name')
        if ([string]::IsNullOrWhiteSpace($name)) {
            $name = [string](Get-EXOPropertyValue -Object $Object -Name 'Identity')
        }

        if ([string]::IsNullOrWhiteSpace($name)) {
            $name = [string](Get-EXOPropertyValue -Object $Object -Name 'DisplayName')
        }

        if ([string]::IsNullOrWhiteSpace($name)) {
            $name = [string](Get-EXOPropertyValue -Object $Object -Name 'UserPrincipalName')
        }

        if ([string]::IsNullOrWhiteSpace($name)) {
            $name = [string](Get-EXOPropertyValue -Object $Object -Name 'PrimarySmtpAddress')
        }

        if ([string]::IsNullOrWhiteSpace($name)) {
            $name = [string](Get-EXOPropertyValue -Object $Object -Name 'Domain')
        }

        return $name
    }

    $getEnabledState = {
        param($Object)

        $value = Get-EXOPropertyValue -Object $Object -Name 'Enabled'
        if ($null -eq $value) {
            $value = Get-EXOPropertyValue -Object $Object -Name 'IsEnabled'
        }

        if ($null -eq $value) {
            $value = Get-EXOPropertyValue -Object $Object -Name 'Enable'
        }

        ConvertTo-EXOBooleanValue -Value $value -Default $false
    }

    $getDefaultObject = {
        param($Items)

        foreach ($item in @(Get-EXOCleanArray -Items $Items)) {
            if (ConvertTo-EXOBooleanValue -Value (Get-EXOPropertyValue -Object $item -Name 'IsDefault') -Default $false) {
                return $item
            }

            $name = [string](& $getObjectName $item)
            if ($name -ieq 'Default' -or $name -ieq 'Default Policy') {
                return $item
            }
        }

        return $null
    }

    $getStringArray = {
        param($Object, [string]$PropertyName)

        @(
            foreach ($item in @(Get-EXOCleanArray -Items (Get-EXOPropertyValue -Object $Object -Name $PropertyName))) {
                $text = [string]$item
                if (-not [string]::IsNullOrWhiteSpace($text)) {
                    $text
                }
            }
        )
    }

    $getObjectNames = {
        param($Items)

        @(
            foreach ($item in @(Get-EXOCleanArray -Items $Items)) {
                $name = [string](& $getObjectName $item)
                if (-not [string]::IsNullOrWhiteSpace($name)) {
                    $name
                }
            }
        )
    }

    $m365FeatureFlags = Get-EXOPropertyValue -Object $Context -Name 'M365FeatureFlags'
    $hasDefenderForOffice365 = ConvertTo-EXOBooleanValue -Value (Get-EXOPropertyValue -Object $m365FeatureFlags -Name 'HasDefenderForOffice365') -Default $false

    $antiPhishCollected = ConvertTo-EXOBooleanValue -Value (Get-EXOPropertyValue -Object $evidence -Name 'AntiPhishCollected') -Default $false
    $contentFilterCollected = ConvertTo-EXOBooleanValue -Value (Get-EXOPropertyValue -Object $evidence -Name 'ContentFilterCollected') -Default $false
    $safeLinksCollected = ConvertTo-EXOBooleanValue -Value (Get-EXOPropertyValue -Object $evidence -Name 'SafeLinksCollected') -Default $false
    $safeAttachmentsCollected = ConvertTo-EXOBooleanValue -Value (Get-EXOPropertyValue -Object $evidence -Name 'SafeAttachmentsCollected') -Default $false
    $dkimCollected = ConvertTo-EXOBooleanValue -Value (Get-EXOPropertyValue -Object $evidence -Name 'DkimCollected') -Default $false
    $orgConfigCollected = ConvertTo-EXOBooleanValue -Value (Get-EXOPropertyValue -Object $evidence -Name 'OrgConfigCollected') -Default $false
    $authPoliciesCollected = ConvertTo-EXOBooleanValue -Value (Get-EXOPropertyValue -Object $evidence -Name 'AuthPoliciesCollected') -Default $false
    $remoteDomainsCollected = ConvertTo-EXOBooleanValue -Value (Get-EXOPropertyValue -Object $evidence -Name 'RemoteDomainsCollected') -Default $false
    $inboundConnectorsCollected = ConvertTo-EXOBooleanValue -Value (Get-EXOPropertyValue -Object $evidence -Name 'InboundConnectorsCollected') -Default $false
    $adminAuditCollected = ConvertTo-EXOBooleanValue -Value (Get-EXOPropertyValue -Object $evidence -Name 'AdminAuditCollected') -Default $false
    $transportConfigCollected = ConvertTo-EXOBooleanValue -Value (Get-EXOPropertyValue -Object $evidence -Name 'TransportConfigCollected') -Default $false
    $transportRulesCollected = ConvertTo-EXOBooleanValue -Value (Get-EXOPropertyValue -Object $evidence -Name 'TransportRulesCollected') -Default $false
    $outboundSpamCollected = ConvertTo-EXOBooleanValue -Value (Get-EXOPropertyValue -Object $evidence -Name 'OutboundSpamCollected') -Default $false
    $quarantineCollected = ConvertTo-EXOBooleanValue -Value (Get-EXOPropertyValue -Object $evidence -Name 'QuarantineCollected') -Default $false
    $mailSecGroupsCollected = ConvertTo-EXOBooleanValue -Value (Get-EXOPropertyValue -Object $evidence -Name 'MailSecGroupsCollected') -Default $false
    $allUsersCollected = ConvertTo-EXOBooleanValue -Value (Get-EXOPropertyValue -Object $evidence -Name 'AllUsersCollected') -Default $false

    $antiPhishPolicies = @(Get-EXOCleanArray -Items (Get-EXOPropertyValue -Object $evidence -Name 'AntiPhishPolicies'))
    $contentFilterPolicies = @(Get-EXOCleanArray -Items (Get-EXOPropertyValue -Object $evidence -Name 'ContentFilterPolicies'))
    $safeLinksPolicies = @(Get-EXOCleanArray -Items (Get-EXOPropertyValue -Object $evidence -Name 'SafeLinksPolicy'))
    $safeAttachmentPolicies = @(Get-EXOCleanArray -Items (Get-EXOPropertyValue -Object $evidence -Name 'SafeAttachmentsPolicy'))
    $dkimConfigs = @(Get-EXOCleanArray -Items (Get-EXOPropertyValue -Object $evidence -Name 'DkimConfig'))
    $orgConfig = Get-EXOPropertyValue -Object $evidence -Name 'OrgConfig'
    $authPolicies = @(Get-EXOCleanArray -Items (Get-EXOPropertyValue -Object $evidence -Name 'AuthPolicies'))
    $remoteDomains = @(Get-EXOCleanArray -Items (Get-EXOPropertyValue -Object $evidence -Name 'RemoteDomains'))
    $inboundConnectors = @(Get-EXOCleanArray -Items (Get-EXOPropertyValue -Object $evidence -Name 'InboundConnectors'))
    $adminAuditConfig = Get-EXOPropertyValue -Object $evidence -Name 'AdminAuditConfig'
    $transportConfig = Get-EXOPropertyValue -Object $evidence -Name 'TransportConfig'
    $transportRules = @(Get-EXOCleanArray -Items (Get-EXOPropertyValue -Object $evidence -Name 'TransportRules'))
    $outboundSpamPolicies = @(Get-EXOCleanArray -Items (Get-EXOPropertyValue -Object $evidence -Name 'OutboundSpamPolicy'))
    $quarantinePolicies = @(Get-EXOCleanArray -Items (Get-EXOPropertyValue -Object $evidence -Name 'QuarantinePolicies'))
    $mailSecGroups = @(Get-EXOCleanArray -Items (Get-EXOPropertyValue -Object $evidence -Name 'MailSecGroups'))

    $enabledAntiPhishPolicies = @($antiPhishPolicies | Where-Object { & $getEnabledState $_ })
    $enabledSafeLinksPolicies = @($safeLinksPolicies | Where-Object { & $getEnabledState $_ })
    $enabledSafeAttachmentPolicies = @($safeAttachmentPolicies | Where-Object { & $getEnabledState $_ })

    $antiPhishPolicyNames = @(& $getObjectNames $antiPhishPolicies)
    $enabledAntiPhishPolicyNames = @(& $getObjectNames $enabledAntiPhishPolicies)
    $safeLinksPolicyNames = @(& $getObjectNames $safeLinksPolicies)
    $enabledSafeLinksPolicyNames = @(& $getObjectNames $enabledSafeLinksPolicies)
    $safeAttachmentPolicyNames = @(& $getObjectNames $safeAttachmentPolicies)
    $enabledSafeAttachmentPolicyNames = @(& $getObjectNames $enabledSafeAttachmentPolicies)
    $mailSecGroupNames = @(
        foreach ($group in @($mailSecGroups)) {
            $name = [string](Get-EXOPropertyValue -Object $group -Name 'displayName')
            if ([string]::IsNullOrWhiteSpace($name)) {
                $name = [string](& $getObjectName $group)
            }

            if (-not [string]::IsNullOrWhiteSpace($name)) {
                $name
            }
        }
    )

    $defaultAntiPhishPolicy = & $getDefaultObject $antiPhishPolicies
    $defaultContentFilterPolicy = & $getDefaultObject $contentFilterPolicies
    $defaultRemoteDomain = & $getDefaultObject $remoteDomains
    if ($null -eq $defaultRemoteDomain) {
        foreach ($remoteDomain in @($remoteDomains)) {
            $domainName = [string](Get-EXOPropertyValue -Object $remoteDomain -Name 'DomainName')
            if ($domainName -eq '*') {
                $defaultRemoteDomain = $remoteDomain
                break
            }
        }
    }

    $defaultOutboundSpamPolicy = & $getDefaultObject $outboundSpamPolicies
    $defaultAntiPhishPolicyName = [string](& $getObjectName $defaultAntiPhishPolicy)
    $defaultContentFilterPolicyName = [string](& $getObjectName $defaultContentFilterPolicy)
    $defaultRemoteDomainName = [string](& $getObjectName $defaultRemoteDomain)
    if ([string]::IsNullOrWhiteSpace($defaultRemoteDomainName)) {
        $defaultRemoteDomainName = [string](Get-EXOPropertyValue -Object $defaultRemoteDomain -Name 'DomainName')
    }

    $defaultOutboundSpamPolicyName = [string](& $getObjectName $defaultOutboundSpamPolicy)

    $potentialUnblockedSharedMailboxUsers = @()
    $potentialUnblockedSharedMailboxCount = $null
    $potentialSharedMailboxQuerySucceeded = $false
    $potentialSharedMailboxQueryError = ''

    if ($true) {
        $graphRequest = Get-Command -Name 'Invoke-MgGraphRequest' -ErrorAction SilentlyContinue
        if ($graphRequest) {
            try {
                $nextUri = "v1.0/users?`$filter=assignedLicenses/`$count eq 0 and accountEnabled eq true&`$select=id,displayName,userPrincipalName,accountEnabled&`$count=true"
                $pageCount = 0

                while (-not [string]::IsNullOrWhiteSpace($nextUri)) {
                    $pageCount++
                    if ($pageCount -gt 100) {
                        throw 'Shared mailbox candidate query exceeded the maximum page limit.'
                    }

                    $response = Invoke-MgGraphRequest `
                        -Method GET `
                        -Uri $nextUri `
                        -Headers @{ ConsistencyLevel = 'eventual' } `
                        -OutputType PSObject `
                        -ErrorAction Stop

                    if ($null -eq $potentialUnblockedSharedMailboxCount) {
                        $odataCount = Get-EXOPropertyValue -Object $response -Name '@odata.count'
                        if ($null -ne $odataCount -and -not [string]::IsNullOrWhiteSpace([string]$odataCount)) {
                            try {
                                $potentialUnblockedSharedMailboxCount = [int]$odataCount
                            }
                            catch {
                                $potentialUnblockedSharedMailboxCount = $null
                            }
                        }
                    }

                    $potentialUnblockedSharedMailboxUsers += @(Get-EXOCleanArray -Items (Get-EXOPropertyValue -Object $response -Name 'value'))
                    $nextUri = [string](Get-EXOPropertyValue -Object $response -Name '@odata.nextLink')
                    if ([string]::IsNullOrWhiteSpace($nextUri)) {
                        $nextUri = $null
                    }
                }

                if ($null -eq $potentialUnblockedSharedMailboxCount) {
                    $potentialUnblockedSharedMailboxCount = @($potentialUnblockedSharedMailboxUsers).Count
                }

                $potentialSharedMailboxQuerySucceeded = $true
            }
            catch {
                $potentialSharedMailboxQueryError = [string]$_.Exception.Message
            }
        }
        else {
            $potentialSharedMailboxQueryError = 'Invoke-MgGraphRequest cmdlet is unavailable.'
        }
    }

    $potentialUnblockedSharedMailboxNames = @(
        foreach ($user in @($potentialUnblockedSharedMailboxUsers)) {
            $userName = [string](Get-EXOPropertyValue -Object $user -Name 'userPrincipalName')
            if ([string]::IsNullOrWhiteSpace($userName)) {
                $userName = [string](Get-EXOPropertyValue -Object $user -Name 'displayName')
            }

            if (-not [string]::IsNullOrWhiteSpace($userName)) {
                $userName
            }
        }
    )

    $tenantPrimaryDomain = [string](Get-EXOPropertyValue -Object $Context -Name 'TenantPrimaryDomain')
    $spfTxtRecords = @()
    $spfFound = $false
    $spfDnsQuerySucceeded = $false
    $spfDnsResolutionFailed = $false
    $spfDnsError = ''
    $dmarcTxtRecords = @()
    $dmarcFound = $false
    $dmarcDnsQuerySucceeded = $false
    $dmarcDnsResolutionFailed = $false
    $dmarcDnsError = ''
    $dmarcRecord = ''

    if (-not [string]::IsNullOrWhiteSpace($tenantPrimaryDomain)) {
        $resolveDnsName = Get-Command -Name 'Resolve-DnsName' -ErrorAction SilentlyContinue
        if ($resolveDnsName) {
            try {
                $dnsErrors = @()
                $txtResults = @(Resolve-DnsName -Name $tenantPrimaryDomain -Type TXT -ErrorAction SilentlyContinue -ErrorVariable +dnsErrors)

                foreach ($txtResult in @($txtResults)) {
                    $recordStrings = @(
                        foreach ($stringValue in @(Get-EXOCleanArray -Items (Get-EXOPropertyValue -Object $txtResult -Name 'Strings'))) {
                            [string]$stringValue
                        }
                    )

                    if (@($recordStrings).Count -gt 0) {
                        $spfTxtRecords += (@($recordStrings) -join '')
                    }
                }

                $spfTxtRecords = @(Get-EXOUniqueStrings -Items $spfTxtRecords)
                $spfFound = @($spfTxtRecords | Where-Object { $_ -like '*v=spf1*' }).Count -gt 0

                if (@($txtResults).Count -gt 0 -or @($dnsErrors).Count -eq 0) {
                    $spfDnsQuerySucceeded = $true
                }
                else {
                    $spfDnsError = [string]$dnsErrors[0].Exception.Message
                    $normalizedDnsError = $spfDnsError.ToLowerInvariant()
                    if ($normalizedDnsError -like '*no records*' -or $normalizedDnsError -like '*does not exist*' -or $normalizedDnsError -like '*nxdomain*') {
                        $spfDnsQuerySucceeded = $true
                    }
                    else {
                        $spfDnsResolutionFailed = $true
                    }
                }
            }
            catch {
                $spfDnsError = [string]$_.Exception.Message
                $spfDnsResolutionFailed = $true
            }

            try {
                $dmarcDnsErrors = @()
                $dmarcTxtResults = @(Resolve-DnsName -Name ("_dmarc.{0}" -f $tenantPrimaryDomain) -Type TXT -ErrorAction SilentlyContinue -ErrorVariable +dmarcDnsErrors)
                foreach ($txtResult in @($dmarcTxtResults)) {
                    $recordStrings = @(
                        foreach ($stringValue in @(Get-EXOCleanArray -Items (Get-EXOPropertyValue -Object $txtResult -Name 'Strings'))) {
                            [string]$stringValue
                        }
                    )

                    if (@($recordStrings).Count -gt 0) {
                        $dmarcTxtRecords += (@($recordStrings) -join '')
                    }
                }

                $dmarcTxtRecords = @(Get-EXOUniqueStrings -Items $dmarcTxtRecords)
                $dmarcRecord = [string](@($dmarcTxtRecords | Where-Object { $_ -like '*v=DMARC1*' } | Select-Object -First 1))
                $dmarcFound = -not [string]::IsNullOrWhiteSpace($dmarcRecord)

                if (@($dmarcTxtResults).Count -gt 0 -or @($dmarcDnsErrors).Count -eq 0) {
                    $dmarcDnsQuerySucceeded = $true
                }
                else {
                    $dmarcDnsError = [string]$dmarcDnsErrors[0].Exception.Message
                    $normalizedDmarcError = $dmarcDnsError.ToLowerInvariant()
                    if ($normalizedDmarcError -like '*no records*' -or $normalizedDmarcError -like '*does not exist*' -or $normalizedDmarcError -like '*nxdomain*') {
                        $dmarcDnsQuerySucceeded = $true
                    }
                    else {
                        $dmarcDnsResolutionFailed = $true
                    }
                }
            }
            catch {
                $dmarcDnsError = [string]$_.Exception.Message
                $dmarcDnsResolutionFailed = $true
            }
        }
        else {
            $spfDnsError = 'Resolve-DnsName cmdlet is unavailable.'
            $spfDnsResolutionFailed = $true
            $dmarcDnsError = 'Resolve-DnsName cmdlet is unavailable.'
            $dmarcDnsResolutionFailed = $true
        }
    }
    else {
        $spfDnsError = 'Tenant primary domain is unavailable.'
        $spfDnsResolutionFailed = $true
        $dmarcDnsError = 'Tenant primary domain is unavailable.'
        $dmarcDnsResolutionFailed = $true
    }

    $dkimDomainStates = @(
        foreach ($config in @($dkimConfigs)) {
            $domainName = [string](Get-EXOPropertyValue -Object $config -Name 'Domain')
            if ([string]::IsNullOrWhiteSpace($domainName)) {
                $domainName = [string](& $getObjectName $config)
            }

            [pscustomobject]@{
                Domain  = $domainName
                Enabled = ConvertTo-EXOBooleanValue -Value (Get-EXOPropertyValue -Object $config -Name 'Enabled') -Default $false
            }
        }
    )

    $disabledDkimDomains = @(
        foreach ($domainState in @($dkimDomainStates | Where-Object { -not $_.Enabled })) {
            [string]$domainState.Domain
        }
    )

    $basicAuthPolicyStates = @(
        foreach ($policy in @($authPolicies)) {
            $policyName = [string](& $getObjectName $policy)
            $enabledBasicAuthProtocols = @()

            foreach ($property in $policy.PSObject.Properties) {
                if ([string]$property.Name -notlike 'AllowBasicAuth*') {
                    continue
                }

                if (ConvertTo-EXOBooleanValue -Value $property.Value -Default $false) {
                    $enabledBasicAuthProtocols += [string]$property.Name
                }
            }

            [pscustomobject]@{
                PolicyName                = $policyName
                EnabledBasicAuthProtocols = @(Get-EXOUniqueStrings -Items $enabledBasicAuthProtocols)
            }
        }
    )

    $basicAuthEnabledPolicyNames = @(
        foreach ($policyState in @($basicAuthPolicyStates | Where-Object { @($_.EnabledBasicAuthProtocols).Count -gt 0 })) {
            [string]$policyState.PolicyName
        }
    )

    $unrestrictedInboundConnectors = @(
        foreach ($connector in @($inboundConnectors)) {
            if (-not (ConvertTo-EXOBooleanValue -Value (Get-EXOPropertyValue -Object $connector -Name 'Enabled') -Default $false)) {
                continue
            }

            $senderIpAddresses = @(& $getStringArray $connector 'SenderIPAddresses')
            if (@($senderIpAddresses).Count -eq 0) {
                $senderIpAddresses = @(& $getStringArray $connector 'SenderIpAddresses')
            }

            $senderDomains = @(& $getStringArray $connector 'SenderDomains')
            if (@($senderIpAddresses).Count -gt 0 -or @($senderDomains).Count -gt 0) {
                continue
            }

            [pscustomobject]@{
                Name              = [string](& $getObjectName $connector)
                SenderIPAddresses = @($senderIpAddresses)
                SenderDomains     = @($senderDomains)
            }
        }
    )

    $defaultContentFilterBulkThreshold = $null
    $defaultContentFilterBulkThresholdRaw = Get-EXOPropertyValue -Object $defaultContentFilterPolicy -Name 'BulkThreshold'
    if ($null -ne $defaultContentFilterBulkThresholdRaw -and -not [string]::IsNullOrWhiteSpace([string]$defaultContentFilterBulkThresholdRaw)) {
        try {
            $defaultContentFilterBulkThreshold = [int]$defaultContentFilterBulkThresholdRaw
        }
        catch {
            $defaultContentFilterBulkThreshold = $null
        }
    }

    $oauth2ClientProfileEnabled = ConvertTo-EXOBooleanValue -Value (Get-EXOPropertyValue -Object $orgConfig -Name 'OAuth2ClientProfileEnabled') -Default $null
    $smtpClientAuthenticationDisabled = ConvertTo-EXOBooleanValue -Value (Get-EXOPropertyValue -Object $orgConfig -Name 'SmtpClientAuthenticationDisabled') -Default $null
    $auditDisabled = ConvertTo-EXOBooleanValue -Value (Get-EXOPropertyValue -Object $orgConfig -Name 'AuditDisabled') -Default $null
    $defaultRemoteDomainAutoForwardEnabled = ConvertTo-EXOBooleanValue -Value (Get-EXOPropertyValue -Object $defaultRemoteDomain -Name 'AutoForwardEnabled') -Default $null
    $adminAuditLogEnabled = ConvertTo-EXOBooleanValue -Value (Get-EXOPropertyValue -Object $adminAuditConfig -Name 'AdminAuditLogEnabled') -Default $null
    $unifiedAuditLogEnabled = ConvertTo-EXOBooleanValue -Value (Get-EXOPropertyValue -Object $adminAuditConfig -Name 'UnifiedAuditLogIngestionEnabled') -Default $null
    $defaultOutboundNotifyOutboundSpam = ConvertTo-EXOBooleanValue -Value (Get-EXOPropertyValue -Object $defaultOutboundSpamPolicy -Name 'NotifyOutboundSpam') -Default $false
    $defaultOutboundBccSuspiciousOutboundMail = ConvertTo-EXOBooleanValue -Value (Get-EXOPropertyValue -Object $defaultOutboundSpamPolicy -Name 'BccSuspiciousOutboundMail') -Default $false
    $defaultOutboundAdditionalRecipients = @(Get-EXOUniqueStrings -Items (& $getStringArray $defaultOutboundSpamPolicy 'BccSuspiciousOutboundAdditionalRecipients'))
    $defaultAntiPhishHighConfidencePhishAction = [string](Get-EXOPropertyValue -Object $defaultAntiPhishPolicy -Name 'HighConfidencePhishAction')

    $transportRuleBypassStates = @(
        foreach ($rule in @($transportRules)) {
            $setScl = Get-EXOPropertyValue -Object $rule -Name 'SetSCL'
            $bypassesSpamFiltering = $false

            if ($null -ne $setScl -and -not [string]::IsNullOrWhiteSpace([string]$setScl)) {
                try {
                    $bypassesSpamFiltering = ([int]$setScl -eq -1)
                }
                catch {
                    $bypassesSpamFiltering = ([string]$setScl -eq '-1')
                }
            }

            if (-not $bypassesSpamFiltering) {
                continue
            }

            $senderIpRanges = @(Get-EXOUniqueStrings -Items (& $getStringArray $rule 'SenderIpRanges'))
            if (@($senderIpRanges).Count -eq 0) {
                $senderIpRanges = @(Get-EXOUniqueStrings -Items (& $getStringArray $rule 'SenderIPRanges'))
            }

            $senderDomains = @(Get-EXOUniqueStrings -Items (& $getStringArray $rule 'SenderDomainIs'))
            if (@($senderIpRanges).Count -gt 0 -or @($senderDomains).Count -gt 0) {
                continue
            }

            [pscustomobject]@{
                Name           = [string](& $getObjectName $rule)
                SetSCL         = $setScl
                SenderIpRanges = @($senderIpRanges)
                SenderDomains  = @($senderDomains)
            }
        }
    )

    $impersonationProtectionPolicies = @(
        foreach ($policy in @($enabledAntiPhishPolicies)) {
            $enableTargetedUserProtection = ConvertTo-EXOBooleanValue -Value (Get-EXOPropertyValue -Object $policy -Name 'EnableTargetedUserProtection') -Default $false
            $targetedUsers = @(
                foreach ($target in @(Get-EXOCleanArray -Items (Get-EXOPropertyValue -Object $policy -Name 'TargetedUsersToProtect'))) {
                    $targetName = [string](Get-EXOPropertyValue -Object $target -Name 'UserPrincipalName')
                    if ([string]::IsNullOrWhiteSpace($targetName)) {
                        $targetName = [string](Get-EXOPropertyValue -Object $target -Name 'PrimarySmtpAddress')
                    }

                    if ([string]::IsNullOrWhiteSpace($targetName)) {
                        $targetName = [string](Get-EXOPropertyValue -Object $target -Name 'Name')
                    }

                    if ([string]::IsNullOrWhiteSpace($targetName)) {
                        $targetName = [string](Get-EXOPropertyValue -Object $target -Name 'DisplayName')
                    }

                    if ([string]::IsNullOrWhiteSpace($targetName)) {
                        $targetName = [string]$target
                    }

                    if (-not [string]::IsNullOrWhiteSpace($targetName)) {
                        $targetName
                    }
                }
            )

            if (-not $enableTargetedUserProtection -or @($targetedUsers).Count -eq 0) {
                continue
            }

            [pscustomobject]@{
                PolicyName                    = [string](& $getObjectName $policy)
                EnableTargetedUserProtection  = $enableTargetedUserProtection
                TargetedUsersToProtect        = @(Get-EXOUniqueStrings -Items $targetedUsers)
            }
        }
    )

    $exo001Status = if (-not $antiPhishCollected) { 'Review' } elseif (@($enabledAntiPhishPolicies).Count -gt 0) { 'Passed' } else { 'Failed' }
    $findings += New-AssessmentFinding `
        -Id 'EXO-001' `
        -Title 'Anti-phishing policy configured' `
        -Severity 'High' `
        -Status $exo001Status `
        -Evidence ([pscustomobject]@{
            AntiPhishCollected = $antiPhishCollected
            PolicyCount        = @($antiPhishPolicies).Count
            EnabledPolicyCount = @($enabledAntiPhishPolicies).Count
            EnabledPolicies    = @($enabledAntiPhishPolicyNames)
        }) `
        -WhyItMatters 'Anti-phishing policies help stop impersonation and spoofing attacks before they reach users. Without an active policy, Exchange Online leaves a major email attack path under-protected.' `
        -RemediationKey 'EXO-001' `
        -Category 'Email Security' `
        -AffectedObjects (Get-EXOAffectedObjects -Items $(if ($exo001Status -eq 'Passed') { $enabledAntiPhishPolicyNames } else { $antiPhishPolicyNames })) `
        -Source 'EXO' `
        -ZeroTrustPillar 'Network' `
        -ZeroTrustPrinciple 'Assume Breach' `
        -ScoreWeight 8

    $exo002Status = if (-not $contentFilterCollected) { 'Review' } elseif ($null -ne $defaultContentFilterBulkThreshold -and $defaultContentFilterBulkThreshold -le 6) { 'Passed' } else { 'Review' }
    $findings += New-AssessmentFinding `
        -Id 'EXO-002' `
        -Title 'Anti-spam inbound policy hardened' `
        -Severity 'Medium' `
        -Status $exo002Status `
        -Evidence ([pscustomobject]@{
            ContentFilterCollected = $contentFilterCollected
            DefaultPolicyName      = if ([string]::IsNullOrWhiteSpace($defaultContentFilterPolicyName)) { $null } else { $defaultContentFilterPolicyName }
            BulkThreshold          = $defaultContentFilterBulkThreshold
        }) `
        -WhyItMatters 'A relaxed bulk mail threshold allows more suspicious bulk traffic to land in user mailboxes. Hardening the default inbound spam policy reduces exposure to phishing and graymail abuse.' `
        -RemediationKey 'EXO-002' `
        -Category 'Email Security' `
        -AffectedObjects (Get-EXOAffectedObjects -Items @($defaultContentFilterPolicyName)) `
        -Source 'EXO' `
        -ZeroTrustPillar 'Network' `
        -ZeroTrustPrinciple 'Assume Breach' `
        -ScoreWeight 5

    $exo003Status = if (-not $hasDefenderForOffice365) { 'NotApplicable' } elseif (-not $safeLinksCollected) { 'Review' } elseif (@($enabledSafeLinksPolicies).Count -gt 0) { 'Passed' } else { 'Failed' }
    $findings += New-AssessmentFinding `
        -Id 'EXO-003' `
        -Title 'Safe Links policy enabled' `
        -Severity 'High' `
        -Status $exo003Status `
        -Evidence ([pscustomobject]@{
            HasDefenderForOffice365 = $hasDefenderForOffice365
            SafeLinksCollected      = $safeLinksCollected
            PolicyCount             = @($safeLinksPolicies).Count
            EnabledPolicyCount      = @($enabledSafeLinksPolicies).Count
            EnabledPolicies         = @($enabledSafeLinksPolicyNames)
        }) `
        -WhyItMatters 'Safe Links rewrites and evaluates clicked URLs after delivery, which helps catch malicious destinations that appear benign at send time. Without it, users are more exposed to credential theft and link-based malware.' `
        -RemediationKey 'EXO-003' `
        -Category 'Email Security' `
        -AffectedObjects (Get-EXOAffectedObjects -Items $(if ($exo003Status -eq 'Passed') { $enabledSafeLinksPolicyNames } else { $safeLinksPolicyNames })) `
        -Source 'EXO' `
        -ZeroTrustPillar 'Network' `
        -ZeroTrustPrinciple 'Assume Breach' `
        -ScoreWeight 8 `
        -ScopeExcluded $false

    $exo004Status = if (-not $hasDefenderForOffice365) { 'NotApplicable' } elseif (-not $safeAttachmentsCollected) { 'Review' } elseif (@($enabledSafeAttachmentPolicies).Count -gt 0) { 'Passed' } else { 'Failed' }
    $findings += New-AssessmentFinding `
        -Id 'EXO-004' `
        -Title 'Safe Attachments policy enabled' `
        -Severity 'High' `
        -Status $exo004Status `
        -Evidence ([pscustomobject]@{
            HasDefenderForOffice365  = $hasDefenderForOffice365
            SafeAttachmentsCollected = $safeAttachmentsCollected
            PolicyCount              = @($safeAttachmentPolicies).Count
            EnabledPolicyCount       = @($enabledSafeAttachmentPolicies).Count
            EnabledPolicies          = @($enabledSafeAttachmentPolicyNames)
        }) `
        -WhyItMatters 'Safe Attachments detonates suspicious files before users open them. If it is absent, malicious payloads have a clearer path into mailboxes and endpoints.' `
        -RemediationKey 'EXO-004' `
        -Category 'Email Security' `
        -AffectedObjects (Get-EXOAffectedObjects -Items $(if ($exo004Status -eq 'Passed') { $enabledSafeAttachmentPolicyNames } else { $safeAttachmentPolicyNames })) `
        -Source 'EXO' `
        -ZeroTrustPillar 'Network' `
        -ZeroTrustPrinciple 'Assume Breach' `
        -ScoreWeight 8 `
        -ScopeExcluded $false

    $exo005Status = if (-not $dkimCollected) { 'Review' } elseif (@($disabledDkimDomains).Count -gt 0) { 'Failed' } else { 'Passed' }
    $findings += New-AssessmentFinding `
        -Id 'EXO-005' `
        -Title 'DKIM signing enabled for all verified domains' `
        -Severity 'High' `
        -Status $exo005Status `
        -Evidence ([pscustomobject]@{
            DkimCollected = $dkimCollected
            Domains       = @($dkimDomainStates)
        }) `
        -WhyItMatters 'DKIM helps recipients validate that mail claiming to come from your domain was signed by an authorized sender. Missing DKIM weakens anti-spoofing controls and DMARC enforcement.' `
        -RemediationKey 'EXO-005' `
        -Category 'Email Security' `
        -AffectedObjects (Get-EXOAffectedObjects -Items $disabledDkimDomains) `
        -Source 'EXO' `
        -ZeroTrustPillar 'Network' `
        -ZeroTrustPrinciple 'Assume Breach' `
        -ScoreWeight 7

    $exo006Status = if (-not $orgConfigCollected) { 'Review' } elseif ($oauth2ClientProfileEnabled -eq $true) { 'Passed' } elseif ($oauth2ClientProfileEnabled -eq $false) { 'Failed' } else { 'Review' }
    $findings += New-AssessmentFinding `
        -Id 'EXO-006' `
        -Title 'Modern authentication enabled for Exchange Online' `
        -Severity 'Critical' `
        -Status $exo006Status `
        -Evidence ([pscustomobject]@{
            OrgConfigCollected         = $orgConfigCollected
            OAuth2ClientProfileEnabled = $oauth2ClientProfileEnabled
        }) `
        -WhyItMatters 'Modern authentication enables stronger controls like MFA and conditional access for Exchange Online clients. If legacy auth remains required, attackers can bypass stronger sign-in protections more easily.' `
        -RemediationKey 'EXO-006' `
        -Category 'Email Security' `
        -AffectedObjects (Get-EXOAffectedObjects -Items @('OrganizationConfig')) `
        -Source 'EXO' `
        -ZeroTrustPillar 'Network' `
        -ZeroTrustPrinciple 'Verify Explicitly' `
        -ScoreWeight 10

    $exo007Status = if (-not $authPoliciesCollected) { 'Review' } elseif (@($basicAuthEnabledPolicyNames).Count -gt 0) { 'Failed' } else { 'Passed' }
    $findings += New-AssessmentFinding `
        -Id 'EXO-007' `
        -Title 'Basic authentication disabled for legacy protocols' `
        -Severity 'High' `
        -Status $exo007Status `
        -Evidence ([pscustomobject]@{
            AuthPoliciesCollected = $authPoliciesCollected
            Policies              = @($basicAuthPolicyStates)
        }) `
        -WhyItMatters 'Basic authentication is highly replayable and widely targeted by password-spray attacks. Disabling it across legacy protocols closes one of the most abused identity paths in Exchange Online.' `
        -RemediationKey 'EXO-007' `
        -Category 'Email Security' `
        -AffectedObjects (Get-EXOAffectedObjects -Items $basicAuthEnabledPolicyNames) `
        -Source 'EXO' `
        -ZeroTrustPillar 'Network' `
        -ZeroTrustPrinciple 'Verify Explicitly' `
        -ScoreWeight 8

    $exo008Status = if (-not $orgConfigCollected) { 'Review' } elseif ($auditDisabled -eq $false) { 'Passed' } elseif ($auditDisabled -eq $true) { 'Failed' } else { 'Review' }
    $findings += New-AssessmentFinding `
        -Id 'EXO-008' `
        -Title 'Mailbox auditing enabled by default for the organization' `
        -Severity 'Medium' `
        -Status $exo008Status `
        -Evidence ([pscustomobject]@{
            OrgConfigCollected = $orgConfigCollected
            AuditDisabled      = $auditDisabled
        }) `
        -WhyItMatters 'Mailbox auditing gives responders a record of mailbox access and changes after suspicious activity. Without it, email investigations lose important evidence and become slower to contain.' `
        -RemediationKey 'EXO-008' `
        -Category 'Email Security' `
        -AffectedObjects (Get-EXOAffectedObjects -Items @('OrganizationConfig')) `
        -Source 'EXO' `
        -ZeroTrustPillar 'Data' `
        -ZeroTrustPrinciple 'Assume Breach' `
        -ScoreWeight 5

    $exo009Status = if (-not $remoteDomainsCollected) { 'Review' } elseif ($defaultRemoteDomainAutoForwardEnabled -eq $false) { 'Passed' } elseif ($defaultRemoteDomainAutoForwardEnabled -eq $true) { 'Failed' } else { 'Review' }
    $findings += New-AssessmentFinding `
        -Id 'EXO-009' `
        -Title 'External email auto-forwarding restricted' `
        -Severity 'High' `
        -Status $exo009Status `
        -Evidence ([pscustomobject]@{
            RemoteDomainsCollected = $remoteDomainsCollected
            DefaultRemoteDomain    = if ([string]::IsNullOrWhiteSpace($defaultRemoteDomainName)) { $null } else { $defaultRemoteDomainName }
            AutoForwardEnabled     = $defaultRemoteDomainAutoForwardEnabled
        }) `
        -WhyItMatters 'Unrestricted auto-forwarding lets compromised mailboxes quietly exfiltrate business email to external destinations. Tightening the default remote domain reduces a common persistence and data-loss path.' `
        -RemediationKey 'EXO-009' `
        -Category 'Email Security' `
        -AffectedObjects (Get-EXOAffectedObjects -Items @($defaultRemoteDomainName)) `
        -Source 'EXO' `
        -ZeroTrustPillar 'Data' `
        -ZeroTrustPrinciple 'Use Least Privilege' `
        -ScoreWeight 8

    $exo010Status = if (-not $inboundConnectorsCollected) { 'Review' } elseif (@($unrestrictedInboundConnectors).Count -gt 0) { 'Failed' } else { 'Passed' }
    $findings += New-AssessmentFinding `
        -Id 'EXO-010' `
        -Title 'No unrestricted inbound connectors from the internet' `
        -Severity 'High' `
        -Status $exo010Status `
        -Evidence ([pscustomobject]@{
            InboundConnectorsCollected = $inboundConnectorsCollected
            UnrestrictedConnectors     = @($unrestrictedInboundConnectors)
        }) `
        -WhyItMatters 'Broad inbound connectors can create implicit trust paths that bypass normal hygiene expectations. Restricting connector scope helps prevent unauthorized relay and spoofing routes from the internet.' `
        -RemediationKey 'EXO-010' `
        -Category 'Email Security' `
        -AffectedObjects (Get-EXOAffectedObjects -Items @($unrestrictedInboundConnectors | ForEach-Object { $_.Name })) `
        -Source 'EXO' `
        -ZeroTrustPillar 'Network' `
        -ZeroTrustPrinciple 'Assume Breach' `
        -ScoreWeight 7

    $exo011Status = if (-not $adminAuditCollected) { 'Review' } elseif ($adminAuditLogEnabled -eq $true) { 'Passed' } elseif ($adminAuditLogEnabled -eq $false) { 'Failed' } else { 'Review' }
    $findings += New-AssessmentFinding `
        -Id 'EXO-011' `
        -Title 'Admin audit log enabled' `
        -Severity 'Medium' `
        -Status $exo011Status `
        -Evidence ([pscustomobject]@{
            AdminAuditCollected  = $adminAuditCollected
            AdminAuditLogEnabled = $adminAuditLogEnabled
        }) `
        -WhyItMatters 'Administrative audit logging records privileged changes that matter during investigations and change review. If it is disabled, critical admin activity becomes much harder to trace.' `
        -RemediationKey 'EXO-011' `
        -Category 'Email Security' `
        -AffectedObjects (Get-EXOAffectedObjects -Items @('AdminAuditLogConfig')) `
        -Source 'EXO' `
        -ZeroTrustPillar 'Data' `
        -ZeroTrustPrinciple 'Assume Breach' `
        -ScoreWeight 5

    $exo012Status = if (-not $adminAuditCollected) { 'Review' } elseif ($unifiedAuditLogEnabled -eq $true) { 'Passed' } elseif ($unifiedAuditLogEnabled -eq $false) { 'Failed' } else { 'Review' }
    $findings += New-AssessmentFinding `
        -Id 'EXO-012' `
        -Title 'Unified audit log enabled' `
        -Severity 'High' `
        -Status $exo012Status `
        -Evidence ([pscustomobject]@{
            AdminAuditCollected             = $adminAuditCollected
            UnifiedAuditLogIngestionEnabled = $unifiedAuditLogEnabled
        }) `
        -WhyItMatters 'The unified audit log provides cross-workload activity visibility that defenders rely on for incident reconstruction. If ingestion is off, important user and admin events may never reach the audit trail.' `
        -RemediationKey 'EXO-012' `
        -Category 'Email Security' `
        -AffectedObjects (Get-EXOAffectedObjects -Items @('AdminAuditLogConfig')) `
        -Source 'EXO' `
        -ZeroTrustPillar 'Data' `
        -ZeroTrustPrinciple 'Assume Breach' `
        -ScoreWeight 7

    $exo013Status = if (-not $outboundSpamCollected) { 'Review' } elseif ($defaultOutboundNotifyOutboundSpam -or @($defaultOutboundAdditionalRecipients).Count -gt 0) { 'Passed' } else { 'Review' }
    $findings += New-AssessmentFinding `
        -Id 'EXO-013' `
        -Title 'Outbound spam notification recipients configured' `
        -Severity 'Low' `
        -Status $exo013Status `
        -Evidence ([pscustomobject]@{
            OutboundSpamCollected                     = $outboundSpamCollected
            DefaultPolicyName                         = if ([string]::IsNullOrWhiteSpace($defaultOutboundSpamPolicyName)) { $null } else { $defaultOutboundSpamPolicyName }
            NotifyOutboundSpam                        = $defaultOutboundNotifyOutboundSpam
            BccSuspiciousOutboundMail                 = $defaultOutboundBccSuspiciousOutboundMail
            BccSuspiciousOutboundAdditionalRecipients = @($defaultOutboundAdditionalRecipients)
        }) `
        -WhyItMatters 'Outbound spam notifications help administrators spot compromised accounts that start sending suspicious mail. Without an alert path, abuse can continue longer before responders notice it.' `
        -RemediationKey 'EXO-013' `
        -Category 'Email Security' `
        -AffectedObjects (Get-EXOAffectedObjects -Items @($defaultOutboundSpamPolicyName)) `
        -Source 'EXO' `
        -ZeroTrustPillar 'Network' `
        -ZeroTrustPrinciple 'Assume Breach' `
        -ScoreWeight 3

    $exo014Status = if (-not $quarantineCollected -or -not $antiPhishCollected) {
        'Review'
    }
    elseif ($defaultAntiPhishHighConfidencePhishAction -ieq 'Quarantine') {
        'Passed'
    }
    elseif (-not [string]::IsNullOrWhiteSpace($defaultAntiPhishHighConfidencePhishAction)) {
        'Failed'
    }
    else {
        'Review'
    }

    $findings += New-AssessmentFinding `
        -Id 'EXO-014' `
        -Title 'Quarantine policy review - high confidence phish action' `
        -Severity 'Medium' `
        -Status $exo014Status `
        -Evidence ([pscustomobject]@{
            QuarantineCollected        = $quarantineCollected
            AntiPhishCollected         = $antiPhishCollected
            DefaultAntiPhishPolicyName = if ([string]::IsNullOrWhiteSpace($defaultAntiPhishPolicyName)) { $null } else { $defaultAntiPhishPolicyName }
            HighConfidencePhishAction  = if ([string]::IsNullOrWhiteSpace($defaultAntiPhishHighConfidencePhishAction)) { $null } else { $defaultAntiPhishHighConfidencePhishAction }
            QuarantinePolicyCount      = @($quarantinePolicies).Count
        }) `
        -WhyItMatters 'High-confidence phish messages should be isolated before users can interact with them. Reviewing this action helps confirm that phishing detections lead to containment instead of inbox delivery.' `
        -RemediationKey 'EXO-014' `
        -Category 'Email Security' `
        -AffectedObjects (Get-EXOAffectedObjects -Items @($defaultAntiPhishPolicyName)) `
        -Source 'EXO' `
        -ZeroTrustPillar 'Network' `
        -ZeroTrustPrinciple 'Assume Breach' `
        -ScoreWeight 5

    $exo015Status = if (-not $transportRulesCollected) { 'Review' } elseif (@($transportRuleBypassStates).Count -gt 0) { 'Failed' } else { 'Passed' }
    $findings += New-AssessmentFinding `
        -Id 'EXO-015' `
        -Title 'No transport rules bypassing spam filtering' `
        -Severity 'High' `
        -Status $exo015Status `
        -Evidence ([pscustomobject]@{
            TransportRulesCollected = $transportRulesCollected
            TransportRuleCount      = @($transportRules).Count
            BypassRules             = @($transportRuleBypassStates)
        }) `
        -WhyItMatters 'Mail flow rules that bypass spam filtering can silently punch holes through the tenant hygiene stack. If they are broad and under-scoped, attackers can exploit them to deliver malicious mail with reduced inspection.' `
        -RemediationKey 'EXO-015' `
        -Category 'Email Security' `
        -AffectedObjects (Get-EXOAffectedObjects -Items @($transportRuleBypassStates | ForEach-Object { $_.Name })) `
        -Source 'EXO' `
        -ZeroTrustPillar 'Network' `
        -ZeroTrustPrinciple 'Assume Breach' `
        -ScoreWeight 7

    $exo016Status = if (-not $antiPhishCollected) { 'Review' } elseif (@($impersonationProtectionPolicies).Count -gt 0) { 'Passed' } else { 'Review' }
    $findings += New-AssessmentFinding `
        -Id 'EXO-016' `
        -Title 'Impersonation protection configured for key users' `
        -Severity 'High' `
        -Status $exo016Status `
        -Evidence ([pscustomobject]@{
            AntiPhishCollected          = $antiPhishCollected
            EnabledAntiPhishPolicyCount = @($enabledAntiPhishPolicies).Count
            ConfiguredPolicyCount       = @($impersonationProtectionPolicies).Count
            ConfiguredPolicies          = @($impersonationProtectionPolicies)
        }) `
        -WhyItMatters 'Targeted user impersonation protection helps defend executives and other sensitive accounts from business email compromise. Without it, high-value users are more exposed to lookalike sender attacks.' `
        -RemediationKey 'EXO-016' `
        -Category 'Email Security' `
        -AffectedObjects (Get-EXOAffectedObjects -Items $(if (@($impersonationProtectionPolicies).Count -gt 0) { @($impersonationProtectionPolicies | ForEach-Object { $_.PolicyName }) } else { $enabledAntiPhishPolicyNames })) `
        -Source 'EXO' `
        -ZeroTrustPillar 'Network' `
        -ZeroTrustPrinciple 'Assume Breach' `
        -ScoreWeight 7

    $exo017Status = if ($mailSecGroupsCollected) { 'Passed' } else { 'Review' }
    $findings += New-AssessmentFinding `
        -Id 'EXO-017' `
        -Title 'Mail-enabled security groups reviewed' `
        -Severity 'Low' `
        -Status $exo017Status `
        -Evidence ([pscustomobject]@{
            MailSecGroupsCollected       = $mailSecGroupsCollected
            MailEnabledSecurityGroupCount = @($mailSecGroups).Count
            Groups                       = @($mailSecGroupNames)
        }) `
        -WhyItMatters 'Mail-enabled security groups often drive access, mail flow exceptions, and delegated administration. Keeping visibility into them supports least-privilege review and change control.' `
        -RemediationKey 'EXO-017' `
        -Category 'Email Security' `
        -AffectedObjects (Get-EXOAffectedObjects -Items $mailSecGroupNames) `
        -Source 'EXO' `
        -ZeroTrustPillar 'Applications' `
        -ZeroTrustPrinciple 'Use Least Privilege' `
        -ScoreWeight 3

    $exo018Status = if (-not $allUsersCollected) { 'Review' } elseif (-not $potentialSharedMailboxQuerySucceeded) { 'Review' } elseif ($potentialUnblockedSharedMailboxCount -eq 0) { 'Passed' } else { 'Review' }
    $findings += New-AssessmentFinding `
        -Id 'EXO-018' `
        -Title 'Shared mailbox accounts have sign-in blocked' `
        -Severity 'Medium' `
        -Status $exo018Status `
        -Evidence ([pscustomobject]@{
            AllUsersCollected                    = $allUsersCollected
            PotentialSharedMailboxQuerySucceeded = $potentialSharedMailboxQuerySucceeded
            PotentialUnblockedSharedMailboxCount = $potentialUnblockedSharedMailboxCount
            PotentialUnblockedSharedMailboxes    = @($potentialUnblockedSharedMailboxNames)
            QueryError                           = if ([string]::IsNullOrWhiteSpace($potentialSharedMailboxQueryError)) { $null } else { $potentialSharedMailboxQueryError }
        }) `
        -WhyItMatters 'Shared mailboxes are not meant to authenticate like user accounts. If unlicensed enabled accounts remain sign-in capable, they can become overlooked identity footholds for attackers.' `
        -RemediationKey 'EXO-018' `
        -Category 'Email Security' `
        -AffectedObjects (Get-EXOAffectedObjects -Items $potentialUnblockedSharedMailboxNames) `
        -Source 'EXO' `
        -ZeroTrustPillar 'Network' `
        -ZeroTrustPrinciple 'Use Least Privilege' `
        -ScoreWeight 6

    $findings += New-AssessmentFinding `
        -Id 'EXO-019' `
        -Title 'Transport Layer Security minimum version enforced' `
        -Severity 'Medium' `
        -Status 'Review' `
        -Evidence ([pscustomobject]@{
            TransportConfigCollected  = $transportConfigCollected
            MinTlsVersion             = Get-EXOPropertyValue -Object $transportConfig -Name 'MinTlsVersion'
            TlsReceiveDomainSecureList = @(Get-EXOCleanArray -Items (Get-EXOPropertyValue -Object $transportConfig -Name 'TlsReceiveDomainSecureList'))
            TlsSendDomainSecureList    = @(Get-EXOCleanArray -Items (Get-EXOPropertyValue -Object $transportConfig -Name 'TlsSendDomainSecureList'))
            ManualReviewRequired      = $true
        }) `
        -WhyItMatters 'TLS version enforcement protects message transport from downgrade and weak-crypto exposure. Exchange transport settings and connector design vary enough that this control needs deliberate tenant review.' `
        -RemediationKey 'EXO-019' `
        -Category 'Email Security' `
        -AffectedObjects (Get-EXOAffectedObjects -Items @('TransportConfig')) `
        -Source 'EXO' `
        -ZeroTrustPillar 'Network' `
        -ZeroTrustPrinciple 'Verify Explicitly' `
        -ScoreWeight 5

    $exo020Status = if ($spfDnsResolutionFailed) { 'Review' } elseif ($spfFound) { 'Passed' } else { 'Failed' }
    $findings += New-AssessmentFinding `
        -Id 'EXO-020' `
        -Title 'Sender Policy Framework (SPF) record present for primary domain' `
        -Severity 'High' `
        -Status $exo020Status `
        -Evidence ([pscustomobject]@{
            TenantPrimaryDomain = if ([string]::IsNullOrWhiteSpace($tenantPrimaryDomain)) { $null } else { $tenantPrimaryDomain }
            SpfFound            = $spfFound
            DnsQuerySucceeded   = $spfDnsQuerySucceeded
            DnsResolutionFailed = $spfDnsResolutionFailed
            TxtRecords          = @($spfTxtRecords)
            RawSpfRecord        = @($spfTxtRecords | Where-Object { $_ -like '*v=spf1*' } | Select-Object -First 1)
            DnsError            = if ([string]::IsNullOrWhiteSpace($spfDnsError)) { $null } else { $spfDnsError }
        }) `
        -WhyItMatters 'SPF helps receiving systems validate which senders are allowed to send mail for your domain. If it is missing, spoofed email is harder to distinguish from legitimate mail and domain abuse becomes easier.' `
        -RemediationKey 'EXO-020' `
        -Category 'Email Security' `
        -AffectedObjects (Get-EXOAffectedObjects -Items @($tenantPrimaryDomain)) `
        -Source 'EXO' `
        -ZeroTrustPillar 'Network' `
        -ZeroTrustPrinciple 'Assume Breach' `
        -ScoreWeight 7

    $exo021Status = if ($dmarcDnsResolutionFailed) { 'Review' } elseif ($dmarcFound) { 'Passed' } else { 'Failed' }
    $findings += New-AssessmentFinding `
        -Id 'EXO-021' `
        -Title 'DMARC record present for primary domain' `
        -Severity 'High' `
        -Status $exo021Status `
        -Evidence ([pscustomobject]@{
            TenantPrimaryDomain = if ([string]::IsNullOrWhiteSpace($tenantPrimaryDomain)) { $null } else { $tenantPrimaryDomain }
            DmarcFound          = $dmarcFound
            DnsQuerySucceeded   = $dmarcDnsQuerySucceeded
            DnsResolutionFailed = $dmarcDnsResolutionFailed
            TxtRecords          = @($dmarcTxtRecords)
            RawDmarcRecord      = if ([string]::IsNullOrWhiteSpace($dmarcRecord)) { $null } else { $dmarcRecord }
            DnsError            = if ([string]::IsNullOrWhiteSpace($dmarcDnsError)) { $null } else { $dmarcDnsError }
        }) `
        -WhyItMatters 'DMARC builds on SPF and DKIM to help receiving systems reject or quarantine spoofed email claiming to come from your domain. Without a DMARC record, domain spoofing resilience is materially weaker.' `
        -RemediationKey 'EXO-021' `
        -Category 'Email Security' `
        -AffectedObjects (Get-EXOAffectedObjects -Items @($tenantPrimaryDomain)) `
        -Source 'EXO' `
        -ZeroTrustPillar 'Network' `
        -ZeroTrustPrinciple 'Assume Breach' `
        -ScoreWeight 7

    $exo022Status = if (-not $orgConfigCollected) { 'Review' } elseif ($smtpClientAuthenticationDisabled -eq $true) { 'Passed' } elseif ($smtpClientAuthenticationDisabled -eq $false) { 'Failed' } else { 'Review' }
    $findings += New-AssessmentFinding `
        -Id 'EXO-022' `
        -Title 'Organization-wide authenticated SMTP disabled unless explicitly required' `
        -Severity 'High' `
        -Status $exo022Status `
        -Evidence ([pscustomobject]@{
            OrgConfigCollected                 = $orgConfigCollected
            SmtpClientAuthenticationDisabled   = $smtpClientAuthenticationDisabled
        }) `
        -WhyItMatters 'Authenticated SMTP remains a common legacy abuse path for password spray and mailbox compromise. If it is left enabled broadly, attackers have another protocol path that may bypass stronger client protections.' `
        -RemediationKey 'EXO-022' `
        -Category 'Email Security' `
        -AffectedObjects (Get-EXOAffectedObjects -Items @('OrganizationConfig')) `
        -Source 'EXO' `
        -ZeroTrustPillar 'Network' `
        -ZeroTrustPrinciple 'Use Least Privilege' `
        -ScoreWeight 7


    $collectorTimestampUtc = [string](Get-EXOPropertyValue -Object $evidence -Name 'CollectionCompletedAtUtc')
    if ([string]::IsNullOrWhiteSpace($collectorTimestampUtc)) {
        $collectorTimestampUtc = [string](Get-EXOPropertyValue -Object $evidence -Name 'CollectionStartedAtUtc')
    }
    $collectionWarnings = @(Get-EXOUniqueStrings -Items (Get-EXOPropertyValue -Object $evidence -Name 'CollectionWarnings'))
    $exo018CollectionWarnings = @($collectionWarnings)
    if (-not $allUsersCollected) {
        $exo018CollectionWarnings += 'Shared mailbox sign-in exposure could not be confirmed from shared Graph user inventory in this run and requires manual validation.'
    }
    if (-not $potentialSharedMailboxQuerySucceeded) {
        if (-not [string]::IsNullOrWhiteSpace($potentialSharedMailboxQueryError)) {
            $exo018CollectionWarnings += ('Shared mailbox sign-in review query did not complete: {0}' -f $potentialSharedMailboxQueryError)
        }
        else {
            $exo018CollectionWarnings += 'Shared mailbox sign-in review query did not complete in this run and requires manual validation.'
        }
    }
    $exo018CollectionWarnings = @(Get-EXOUniqueStrings -Items $exo018CollectionWarnings)

    $metadataByFindingId = @{
        'EXO-002' = New-AssessmentEvidenceMetadata -EvidenceQuality $(if ($contentFilterCollected) { 'BusinessContextReview' } else { 'IncompleteEvidence' }) -SourceCommands @('Get-HostedContentFilterPolicy') -ObjectIdentifiers @($defaultContentFilterPolicyName) -ManualReviewRequired $contentFilterCollected -ManualReviewNote 'Bulk threshold tuning is a useful signal, but anti-spam posture quality still depends on action settings, allow lists, and tenant-specific mail flow design.' -IncompleteEvidence (-not $contentFilterCollected) -CollectionWarnings @($collectionWarnings) -CollectionTimestampUtc $collectorTimestampUtc
        'EXO-013' = New-AssessmentEvidenceMetadata -EvidenceQuality $(if ($outboundSpamCollected) { 'AdvisorySignal' } else { 'IncompleteEvidence' }) -SourceCommands @('Get-HostedOutboundSpamFilterPolicy') -ObjectIdentifiers @($defaultOutboundSpamPolicyName) -IncompleteEvidence (-not $outboundSpamCollected) -CollectionWarnings @($collectionWarnings) -CollectionTimestampUtc $collectorTimestampUtc -ScoreEligibility 'Advisory'
        'EXO-016' = New-AssessmentEvidenceMetadata -EvidenceQuality $(if ($antiPhishCollected) { 'ManualReview' } else { 'IncompleteEvidence' }) -SourceCommands @('Get-AntiPhishPolicy') -ObjectIdentifiers @($impersonationProtectionPolicies | ForEach-Object { $_.PolicyName }) -ManualReviewRequired $antiPhishCollected -ManualReviewNote 'Validate executive targeting, protected-user list quality, and business justification for exclusions before treating impersonation coverage as strong.' -IncompleteEvidence (-not $antiPhishCollected) -CollectionWarnings @($collectionWarnings) -CollectionTimestampUtc $collectorTimestampUtc
        'EXO-017' = New-AssessmentEvidenceMetadata -EvidenceQuality $(if ($mailSecGroupsCollected) { 'AdvisorySignal' } else { 'IncompleteEvidence' }) -SourceApis @('SharedGraphEvidence') -ObjectIdentifiers @($mailSecGroupNames) -IncompleteEvidence (-not $mailSecGroupsCollected) -CollectionWarnings @($collectionWarnings) -CollectionTimestampUtc $collectorTimestampUtc -ScoreEligibility 'Advisory'
        'EXO-018' = New-AssessmentEvidenceMetadata -EvidenceQuality 'ManualReview' -ScoreEligibility 'ManualReview' -CoverageState 'ManualReview' -EvidenceState $(if ($allUsersCollected -and $potentialSharedMailboxQuerySucceeded) { 'Collected' } else { 'Unavailable' }) -SourceApis @('SharedGraphEvidence') -ObjectIdentifiers @($potentialUnblockedSharedMailboxNames) -ManualReviewRequired $true -ManualReviewNote 'Shared mailbox sign-in exposure is inferred heuristically from unlicensed enabled identities and must be validated directly in identity controls and mailbox ownership review.' -CollectionWarnings @($exo018CollectionWarnings) -CollectionTimestampUtc $collectorTimestampUtc
        'EXO-019' = New-AssessmentEvidenceMetadata -EvidenceQuality 'ManualReview' -SourceCommands @('Get-TransportConfig') -ObjectIdentifiers @('TransportConfig') -ManualReviewRequired $true -ManualReviewNote 'TLS posture depends on transport connectors, partner requirements, and mail-flow design. Review connector-level enforcement and exceptions before asserting compliance.' -CollectionWarnings @($collectionWarnings) -CollectionTimestampUtc $collectorTimestampUtc
    }

    foreach ($finding in @($findings)) {
        $findingId = [string](Get-EXOPropertyValue -Object $finding -Name 'Id')
        $metadata = if ($metadataByFindingId.ContainsKey($findingId)) {
            $metadataByFindingId[$findingId]
        }
        else {
            $defaultStatus = [string](Get-EXOPropertyValue -Object $finding -Name 'Status')
            New-AssessmentEvidenceMetadata -EvidenceQuality $(if ($defaultStatus -eq 'Error') { 'IncompleteEvidence' } elseif ($defaultStatus -eq 'Review') { 'ManualReview' } else { [string](Get-EXOPropertyValue -Object (Get-EXOPropertyValue -Object $finding -Name 'Evidence') -Name 'EvidenceQuality') }) -ManualReviewRequired ($defaultStatus -eq 'Review') -ObjectIdentifiers (Get-EXOAffectedObjects -Items (Get-EXOPropertyValue -Object $finding -Name 'AffectedObjects')) -CollectionWarnings @($collectionWarnings) -CollectionTimestampUtc $collectorTimestampUtc
        }

        Set-AssessmentFindingMetadata -Finding $finding -Metadata $metadata | Out-Null
    }

    return @($findings)
}
