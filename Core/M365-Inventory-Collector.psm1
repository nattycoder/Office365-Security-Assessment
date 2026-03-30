Set-StrictMode -Version Latest

function Select-GraphProperty {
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

    $exact = $Object.PSObject.Properties[$Name]
    if ($exact) {
        return $exact.Value
    }

    foreach ($property in $Object.PSObject.Properties) {
        if ([string]::Equals([string]$property.Name, $Name, [System.StringComparison]::OrdinalIgnoreCase)) {
            return $property.Value
        }
    }

    return $null
}

function ConvertTo-CollectorObjectArray {
    [CmdletBinding()]
    param(
        [AllowNull()]$InputObject
    )

    if ($null -eq $InputObject) {
        return @()
    }

    return @($InputObject)
}

function ConvertTo-CollectorBooleanValue {
    [CmdletBinding()]
    param(
        [AllowNull()]$Value,
        [AllowNull()]$Default = $null
    )

    $values = @(
        ConvertTo-CollectorObjectArray -InputObject $Value |
            Where-Object { $null -ne $_ }
    )

    if (@($values).Count -eq 0) {
        return $Default
    }

    if (@($values).Count -gt 1) {
        $recognized = @()
        foreach ($entry in @($values)) {
            $normalized = ConvertTo-CollectorBooleanValue -Value $entry -Default $null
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

function Get-GraphStringValue {
    [CmdletBinding()]
    param(
        [AllowNull()]$Value,
        [string]$Default = ''
    )

    foreach ($entry in @(ConvertTo-CollectorObjectArray -InputObject $Value)) {
        if ($null -eq $entry) {
            continue
        }

        $text = [string]$entry
        if (-not [string]::IsNullOrWhiteSpace($text)) {
            return $text
        }
    }

    return $Default
}

function Get-GraphResponseItems {
    [CmdletBinding()]
    param(
        [AllowNull()]$Response
    )

    $items = Select-GraphProperty -Object $Response -Name 'value'
    if ($null -eq $items) {
        return @(Get-CleanArray -Items $Response)
    }

    return @(Get-CleanArray -Items $items)
}

function Get-CleanArray {
    [CmdletBinding()]
    param(
        [AllowNull()]$Items
    )

    @(
        ConvertTo-CollectorObjectArray -InputObject $Items |
            Where-Object { $null -ne $_ }
    )
}

function Get-UniqueStringArray {
    [CmdletBinding()]
    param(
        [AllowNull()]$Items
    )

    @(
        (Get-CleanArray -Items $Items) |
            Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } |
            ForEach-Object { [string]$_ } |
            Sort-Object -Unique
    )
}

function New-CollectionWarningDetail {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Context,
        [string]$Source = '',
        [string]$Message = ''
    )

    if ([string]::IsNullOrWhiteSpace($Message)) {
        return $null
    }

    [pscustomobject][ordered]@{
        Context = $Context
        Source  = $Source
        Message = $Message
    }
}

function Merge-CollectionWarnings {
    [CmdletBinding()]
    param(
        [AllowNull()][object[]]$Warnings
    )

    $uniqueWarnings = [ordered]@{}
    foreach ($warning in @(Get-CleanArray -Items $Warnings)) {
        $context = [string](Select-GraphProperty -Object $warning -Name 'Context')
        $source = [string](Select-GraphProperty -Object $warning -Name 'Source')
        $message = [string](Select-GraphProperty -Object $warning -Name 'Message')

        if ([string]::IsNullOrWhiteSpace($message)) {
            $message = [string]$warning
        }

        if ([string]::IsNullOrWhiteSpace($message)) {
            continue
        }

        $key = '{0}|{1}|{2}' -f $context, $source, $message
        if (-not $uniqueWarnings.Contains($key)) {
            $uniqueWarnings[$key] = [pscustomobject][ordered]@{
                Context = $context
                Source  = $source
                Message = $message
            }
        }
    }

    return @($uniqueWarnings.Values)
}

function Add-CollectionWarning {
    [CmdletBinding()]
    param(
        [AllowNull()][object[]]$Warnings,
        [Parameter(Mandatory)][string]$Context,
        [string]$Source = '',
        [AllowNull()]$ErrorRecord,
        [string]$Message = ''
    )

    $resolvedMessage = $Message
    if ([string]::IsNullOrWhiteSpace($resolvedMessage) -and $null -ne $ErrorRecord) {
        try {
            $resolvedMessage = [string]$ErrorRecord.Exception.Message
        }
        catch {
        }

        if ([string]::IsNullOrWhiteSpace($resolvedMessage)) {
            $resolvedMessage = [string]$ErrorRecord
        }
    }

    return @(
        Merge-CollectionWarnings -Warnings @(
            $Warnings
            (New-CollectionWarningDetail -Context $Context -Source $Source -Message $resolvedMessage)
        )
    )
}

function Get-CollectorUtcTimestamp {
    [CmdletBinding()]
    param()

    return [System.DateTime]::UtcNow.ToString('o')
}

function Format-CollectionWarnings {
    [CmdletBinding()]
    param(
        [AllowNull()][object[]]$Warnings
    )

    @(
        foreach ($warning in @(Merge-CollectionWarnings -Warnings $Warnings)) {
            $context = [string](Select-GraphProperty -Object $warning -Name 'Context')
            $source = [string](Select-GraphProperty -Object $warning -Name 'Source')
            $message = [string](Select-GraphProperty -Object $warning -Name 'Message')

            if ([string]::IsNullOrWhiteSpace($message)) {
                continue
            }

            if ([string]::IsNullOrWhiteSpace($context) -and [string]::IsNullOrWhiteSpace($source)) {
                $message
                continue
            }

            if ([string]::IsNullOrWhiteSpace($source)) {
                '{0}: {1}' -f $context, $message
                continue
            }

            '{0} [{1}]: {2}' -f $context, $source, $message
        }
    )
}

function Get-CollectorErrorText {
    [CmdletBinding()]
    param(
        [AllowNull()]$ErrorRecord
    )

    if ($null -eq $ErrorRecord) {
        return ''
    }

    try {
        if ($null -ne $ErrorRecord.Exception -and -not [string]::IsNullOrWhiteSpace([string]$ErrorRecord.Exception.Message)) {
            return [string]$ErrorRecord.Exception.Message
        }
    }
    catch {
    }

    try {
        return [string]$ErrorRecord
    }
    catch {
        return ''
    }
}

function New-CollectorAvailabilityState {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$State,
        [string]$Reason = '',
        [string]$Message = '',
        [string]$Source = '',
        [bool]$SupportedByLicense = $true,
        [bool]$Collected = $false
    )

    [pscustomobject][ordered]@{
        State              = $State
        Reason             = $Reason
        Message            = $Message
        Source             = $Source
        SupportedByLicense = [bool]$SupportedByLicense
        Collected          = [bool]$Collected
    }
}

function Resolve-CollectorAvailabilityState {
    [CmdletBinding()]
    param(
        [AllowNull()]$ErrorRecord,
        [string]$Source = '',
        [bool]$SupportedByLicense = $true,
        [bool]$Collected = $false
    )

    if ($Collected) {
        return (New-CollectorAvailabilityState -State 'Collected' -Source $Source -SupportedByLicense:$SupportedByLicense -Collected:$true)
    }

    if (-not $SupportedByLicense) {
        return (New-CollectorAvailabilityState -State 'NotLicensed' -Reason 'LicenseMissing' -Source $Source -SupportedByLicense:$false)
    }

    $message = Get-CollectorErrorText -ErrorRecord $ErrorRecord
    if ([string]::IsNullOrWhiteSpace($message)) {
        return (New-CollectorAvailabilityState -State 'NotCollected' -Reason 'NotCollected' -Source $Source -SupportedByLicense:$SupportedByLicense)
    }

    $state = 'NotCollected'
    $reason = 'NotCollected'
    switch -Regex ($message) {
        '(?i)too many requests|status code[:\s]+429|temporarily unavailable|transient|try again|timed out|timeout|service unavailable|gateway timeout|internal server error|status code[:\s]+50[0-9]' {
            $state = 'NotCollected'
            $reason = 'TransientFailure'
            break
        }
        '(?i)directory role|required role|eligible role|privileged role|role assignment|membership is required|requires one of the following roles' {
            $state = 'LicensedButInaccessible'
            $reason = 'RoleMissing'
            break
        }
        '(?i)permission|permissions|scope|scopes|consent|admin approval' {
            $state = 'LicensedButInaccessible'
            $reason = 'PermissionMissing'
            break
        }
        '(?i)feature not enabled|feature unavailable|not provisioned|tenant feature absent|identity protection is not available|access reviews are not available' {
            $state = 'NotCollected'
            $reason = 'TenantFeatureAbsent'
            break
        }
        '(?i)forbidden|authorization_requestdenied|insufficient privileges|status code[:\s]+403|access is denied' {
            $state = 'LicensedButInaccessible'
            $reason = 'Forbidden'
            break
        }
        '(?i)unauthorized|status code[:\s]+401|authentication' {
            $state = 'LicensedButInaccessible'
            $reason = 'Unauthorized'
            break
        }
        '(?i)not\s+licensed|license|requires.*premium|premium.*required|requires.*subscription|p1|p2' {
            $state = 'NotLicensed'
            $reason = 'LicenseMissing'
            break
        }
        '(?i)badrequest|status code[:\s]+400|request_badrequest|not supported|unsupported|resource not found for the segment|unknown error' {
            $state = 'Unsupported'
            $reason = 'BadRequest'
            break
        }
    }

    return (New-CollectorAvailabilityState -State $state -Reason $reason -Message $message -Source $Source -SupportedByLicense:$SupportedByLicense -Collected:$false)
}

function Get-CollectorConnectionFlag {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$Context,
        [Parameter(Mandatory)][string]$WorkloadName
    )

    $connectedModules = Select-GraphProperty -Object $Context -Name 'ConnectedModules'
    $moduleState = Select-GraphProperty -Object $connectedModules -Name $WorkloadName
    $connectionResults = Select-GraphProperty -Object $Context -Name 'ConnectionResults'
    $connectionRecord = Select-GraphProperty -Object $connectionResults -Name $WorkloadName

    $cache = $null
    try {
        $cache = Get-CollectorCache -Context $Context
    }
    catch {
        $cache = $null
    }

    $runtimeConnectionState = $null
    if ($null -ne $cache -and $cache.Contains('RuntimeConnectionState')) {
        $runtimeConnectionState = Select-GraphProperty -Object $cache['RuntimeConnectionState'] -Name $WorkloadName
    }

    return [bool](
        (ConvertTo-CollectorBooleanValue -Value $moduleState -Default $false) -or
        (ConvertTo-CollectorBooleanValue -Value (Select-GraphProperty -Object $moduleState -Name 'Connected') -Default $false) -or
        (ConvertTo-CollectorBooleanValue -Value $connectionRecord -Default $false) -or
        (ConvertTo-CollectorBooleanValue -Value (Select-GraphProperty -Object $connectionRecord -Name 'Connected') -Default $false) -or
        (ConvertTo-CollectorBooleanValue -Value $runtimeConnectionState -Default $false)
    )
}

function Get-AssessmentGraphPermissionMap {
    [CmdletBinding()]
    param()

    @(
        [pscustomobject][ordered]@{
            Scope     = 'Directory.Read.All'
            WhyNeeded = 'Read shared Microsoft 365 directory evidence including member-user inventory, mail-enabled security groups, and SharePoint administrator role membership.'
            File      = 'Core/M365-Inventory-Collector.psm1'
            Function  = 'Get-SharedGraphEvidence'
            Mandatory = $true
        }
        [pscustomobject][ordered]@{
            Scope     = 'InformationProtectionPolicy.Read'
            WhyNeeded = 'Read sensitivity-label inventory shared into SharePoint evidence collection.'
            File      = 'Core/M365-Inventory-Collector.psm1'
            Function  = 'Get-SharedGraphEvidence'
            Mandatory = $false
        }
    )
}

function Get-CollectorCache {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$Context
    )

    if ($null -eq $Context.PSObject.Properties['Cache'] -or $null -eq $Context.Cache) {
        throw 'Assessment context is missing Cache state. Update Assessment-Context.psm1 before using the collector.'
    }

    if ($null -eq $Context.Cache['RoleNameMap']) {
        $Context.Cache['RoleNameMap'] = @{}
    }

    if ($null -eq $Context.Cache['DifferentialState']) {
        $Context.Cache['DifferentialState'] = @{}
    }

    if ($null -eq $Context.Cache['PrincipalMap']) {
        $Context.Cache['PrincipalMap'] = @{}
    }

    return $Context.Cache
}

function Get-GraphRetryAfterSeconds {
    [CmdletBinding()]
    param(
        [AllowNull()]$Headers
    )

    if ($null -eq $Headers) {
        return $null
    }

    $rawRetryAfter = $null
    if ($Headers -is [System.Collections.IDictionary]) {
        foreach ($key in $Headers.Keys) {
            if ([string]::Equals([string]$key, 'Retry-After', [System.StringComparison]::OrdinalIgnoreCase)) {
                $rawRetryAfter = [string](@($Headers[$key])[0])
                break
            }
        }
    }
    else {
        try {
            $rawRetryAfter = [string](@($Headers.GetValues('Retry-After'))[0])
        }
        catch {
            try {
                $rawRetryAfter = [string](@($Headers['Retry-After'])[0])
            }
            catch {
            }
        }
    }

    if ([string]::IsNullOrWhiteSpace($rawRetryAfter)) {
        return $null
    }

    if ($rawRetryAfter -match '^\d+$') {
        return [int]$rawRetryAfter
    }

    $retryAt = [System.DateTimeOffset]::MinValue
    if ([System.DateTimeOffset]::TryParse($rawRetryAfter, [ref]$retryAt)) {
        return [Math]::Max(0, [int][Math]::Ceiling(($retryAt - [System.DateTimeOffset]::UtcNow).TotalSeconds))
    }

    return $null
}

function Get-GraphBackoffDelaySeconds {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][int]$Attempt
    )

    $baseDelaySeconds = [Math]::Min(30.0, (2.0 * [Math]::Pow(2, [Math]::Max(0, $Attempt - 1))))
    $jitterSeconds = [double](Get-Random -Minimum 0 -Maximum 1000) / 1000
    return [Math]::Min(30.0, ($baseDelaySeconds + $jitterSeconds))
}

function Invoke-GraphRequestWithRetry {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet('GET', 'POST')][string]$Method,
        [Parameter(Mandatory)][string]$Uri,
        [AllowNull()]$Body,
        [string]$ContentType = 'application/json',
        [int]$MaxRetries = 5
    )

    $retryCount = 0
    $lastError = $null

    while ($true) {
        try {
            $requestParameters = @{
                Method      = $Method
                Uri         = $Uri
                OutputType  = 'PSObject'
                ErrorAction = 'Stop'
            }

            if ($PSBoundParameters.ContainsKey('Body')) {
                $requestParameters.Body = $Body
            }

            if ($Method -eq 'POST') {
                $requestParameters.ContentType = $ContentType
            }

            return Invoke-MgGraphRequest @requestParameters
        }
        catch {
            $lastError = $_
            $statusCode = $null
            $response = $null

            try { $response = $_.Exception.Response } catch { $response = $null }
            try {
                if ($response) {
                    $statusCode = [int]$response.StatusCode
                }
            }
            catch {
            }

            if ($null -eq $statusCode) {
                try { $statusCode = [int]$_.Exception.StatusCode } catch { $statusCode = $null }
            }

            $retryAfterSeconds = $null
            $headerSources = @()

            try {
                if ($_.Exception.ResponseHeaders) {
                    $headerSources += ,$_.Exception.ResponseHeaders
                }
            }
            catch {
            }

            try {
                if ($response -and $response.Headers) {
                    $headerSources += ,$response.Headers
                }
            }
            catch {
            }

            foreach ($headers in $headerSources) {
                if ($null -eq $headers) { continue }
                $retryAfterSeconds = Get-GraphRetryAfterSeconds -Headers $headers
                if ($null -ne $retryAfterSeconds) {
                    break
                }
            }

            if ($statusCode -notin @(429, 503, 504)) {
                throw
            }

            if ($retryCount -ge $MaxRetries) {
                $message = if ($null -ne $lastError.Exception) {
                    $lastError.Exception.Message
                }
                else {
                    'Unknown Graph request failure.'
                }

                throw "Graph $Method request to '$Uri' failed after $MaxRetries retries. Last status code: $statusCode. $message"
            }

            $retryCount++
            $sleepSeconds = if ($null -ne $retryAfterSeconds -and $retryAfterSeconds -gt 0) {
                $retryAfterSeconds
            }
            else {
                Get-GraphBackoffDelaySeconds -Attempt $retryCount
            }

            Write-Verbose ("Graph request throttled or unavailable for '{0}'. Waiting {1:N1}s before retry {2} of {3}." -f $Uri, [double]$sleepSeconds, $retryCount, $MaxRetries)
            Start-Sleep -Milliseconds ([int][Math]::Ceiling([double]$sleepSeconds * 1000))
        }
    }
}

function Invoke-GraphCollectionRequest {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Uri,
        [int]$MaxPages = 200
    )

    $items = @()
    $nextUri = $Uri
    $pageCount = 0

    while (-not [string]::IsNullOrWhiteSpace($nextUri)) {
        $pageCount++
        if ($pageCount -gt $MaxPages) {
            throw "Graph collection request exceeded the maximum page limit of $MaxPages for '$Uri'."
        }

        $response = Invoke-GraphRequestWithRetry -Method GET -Uri $nextUri
        $items += @(Get-GraphResponseItems -Response $response)
        $nextUri = [string](Select-GraphProperty -Object $response -Name '@odata.nextLink')
        if ([string]::IsNullOrWhiteSpace($nextUri)) {
            $nextUri = $null
        }
    }

    return @(Get-CleanArray -Items $items)
}

function Get-ContextSharedGraphEvidence {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$Context
    )

    $cache = Get-CollectorCache -Context $Context
    if ($cache.Contains('SharedGraphEvidence')) {
        return $cache['SharedGraphEvidence']
    }

    return $null
}

function Get-SharedGraphEvidence {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$Context
    )

    $cache = Get-CollectorCache -Context $Context
    $cacheKey = 'SharedGraphEvidence'
    if ($cache.Contains($cacheKey)) {
        return $cache[$cacheKey]
    }

    $graphRequest = Get-Command -Name 'Invoke-MgGraphRequest' -ErrorAction SilentlyContinue
    if (-not $graphRequest) {
        return $null
    }

    $result = [ordered]@{
        SharedGraphCollected             = $false
        MailSecurityGroupsCollected      = $false
        MemberUsersCollected             = $false
        SensitivityLabelsCollected       = $false
        SharePointAdminRoleCollected     = $false
        CollectionWarnings               = @()
        CollectionWarningDetails         = @()
        MailSecurityGroups               = @()
        MemberUsers                      = @()
        SensitivityLabels                = @()
        SharePointAdminRoleNames         = @()
        SharePointAdminRoleMembers       = @()
        CollectedAtUtc                   = ''
        CoverageState                    = 'Unknown'
    }

    try {
        $result.MailSecurityGroups = @(Invoke-GraphCollectionRequest -Uri "v1.0/groups?`$filter=mailEnabled eq true and securityEnabled eq true&`$select=id,displayName,mail,groupTypes")
        $result.MailSecurityGroupsCollected = $true
    }
    catch {
        $result.CollectionWarningDetails = Add-CollectionWarning `
            -Warnings $result.CollectionWarningDetails `
            -Context 'Get-SharedGraphEvidence.MailSecurityGroups' `
            -Source "v1.0/groups?`$filter=mailEnabled eq true and securityEnabled eq true&`$select=id,displayName,mail,groupTypes" `
            -ErrorRecord $_
    }

    try {
        $result.MemberUsers = @(Invoke-GraphCollectionRequest -Uri "v1.0/users?`$select=id,displayName,userPrincipalName,accountEnabled,userType,assignedLicenses")
        $result.MemberUsersCollected = $true
    }
    catch {
        $result.CollectionWarningDetails = Add-CollectionWarning `
            -Warnings $result.CollectionWarningDetails `
            -Context 'Get-SharedGraphEvidence.MemberUsers' `
            -Source "v1.0/users?`$select=id,displayName,userPrincipalName,accountEnabled,userType,assignedLicenses" `
            -ErrorRecord $_
    }

    try {
        $result.SensitivityLabels = @(Invoke-GraphCollectionRequest -Uri "beta/informationProtection/sensitivityLabels?`$select=id,name,isActive,contentFormats")
        $result.SensitivityLabelsCollected = $true
    }
    catch {
        $result.CollectionWarningDetails = Add-CollectionWarning `
            -Warnings $result.CollectionWarningDetails `
            -Context 'Get-SharedGraphEvidence.SensitivityLabels' `
            -Source "beta/informationProtection/sensitivityLabels?`$select=id,name,isActive,contentFormats" `
            -ErrorRecord $_
    }

    try {
        $spoAdminRoles = @(Invoke-GraphCollectionRequest -Uri "v1.0/directoryRoles?`$filter=roleTemplateId eq 'f28a1f50-f6e7-4571-818b-6a12f2af6b6c'")
        $result.SharePointAdminRoleNames = @(
            foreach ($role in @($spoAdminRoles)) {
                $roleName = [string](Select-GraphProperty -Object $role -Name 'displayName')
                if (-not [string]::IsNullOrWhiteSpace($roleName)) { $roleName }
            }
        )
        foreach ($role in @($spoAdminRoles)) {
            $roleId = [string](Select-GraphProperty -Object $role -Name 'id')
            if ([string]::IsNullOrWhiteSpace($roleId)) { continue }
            $result.SharePointAdminRoleMembers += @(Invoke-GraphCollectionRequest -Uri ("v1.0/directoryRoles/{0}/members" -f $roleId))
        }
        $result.SharePointAdminRoleCollected = $true
    }
    catch {
        $result.CollectionWarningDetails = Add-CollectionWarning `
            -Warnings $result.CollectionWarningDetails `
            -Context 'Get-SharedGraphEvidence.SharePointAdminRoleMembers' `
            -Source "v1.0/directoryRoles?`$filter=roleTemplateId eq 'f28a1f50-f6e7-4571-818b-6a12f2af6b6c'" `
            -ErrorRecord $_
    }

    $result.SharedGraphCollected = `
        $result.MailSecurityGroupsCollected -or
        $result.MemberUsersCollected -or
        $result.SensitivityLabelsCollected -or
        $result.SharePointAdminRoleCollected

    $result.CollectedAtUtc = Get-CollectorUtcTimestamp
    $result.CoverageState = if ($result.SharedGraphCollected) {
        if (@($result.CollectionWarningDetails).Count -gt 0) { 'Partial' } else { 'Complete' }
    }
    else {
        'Unavailable'
    }
    $result.CollectionWarningDetails = @(Merge-CollectionWarnings -Warnings $result.CollectionWarningDetails)
    $result.CollectionWarnings = @(Format-CollectionWarnings -Warnings $result.CollectionWarningDetails)
    $sharedGraphEvidence = [pscustomobject]$result
    $cache[$cacheKey] = $sharedGraphEvidence
    return $sharedGraphEvidence
}


function Get-SPOCompleteSiteInventory {
    [CmdletBinding()]
    param()

    $sites = @()
    $warningDetails = @()
    $sourceCommand = ''
    $isPartial = $false
    $collectionSucceeded = $false

    try {
        $sourceCommand = 'Get-SPOSite -Limit ALL'
        $sites = @(Get-SPOSite -Limit ALL -ErrorAction Stop)
        $collectionSucceeded = $true
    }
    catch {
        $warningDetails = Add-CollectionWarning `
            -Warnings $warningDetails `
            -Context 'Get-SPOCompleteSiteInventory.Primary' `
            -Source 'Get-SPOSite -Limit ALL' `
            -ErrorRecord $_
    }

    if (-not $collectionSucceeded) {
        try {
            $sourceCommand = 'Get-SPOSite -Limit 200'
            $sites = @(Get-SPOSite -Limit 200 -ErrorAction Stop)
            $collectionSucceeded = $true
            $isPartial = $true
            $warningDetails = Add-CollectionWarning `
                -Warnings $warningDetails `
                -Context 'Get-SPOCompleteSiteInventory.Fallback' `
                -Source 'Get-SPOSite -Limit 200' `
                -Message 'SharePoint site inventory fell back to a 200-site sample. Results are partial and tenant-wide site conclusions should be treated as incomplete.'
        }
        catch {
            $warningDetails = Add-CollectionWarning `
                -Warnings $warningDetails `
                -Context 'Get-SPOCompleteSiteInventory.Fallback' `
                -Source 'Get-SPOSite -Limit 200' `
                -ErrorRecord $_
        }
    }

    [pscustomobject][ordered]@{
        Sites              = @($sites)
        Collected          = [bool]$collectionSucceeded
        IsPartial          = [bool]$isPartial
        SourceCommand      = $sourceCommand
        CollectionWarnings = @(Format-CollectionWarnings -Warnings $warningDetails)
        WarningDetails     = @(Merge-CollectionWarnings -Warnings $warningDetails)
        CollectedAtUtc     = Get-CollectorUtcTimestamp
    }
}

function Get-TargetedEXOEvidence {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$Context
    )

    $connectedModules = Select-GraphProperty -Object $Context -Name 'ConnectedModules'
    $exchangeOnlineState = Select-GraphProperty -Object $connectedModules -Name 'ExchangeOnline'
    $exchangeOnlineConnectedInRuntime = `
        (ConvertTo-CollectorBooleanValue -Value $exchangeOnlineState -Default $false) -or
        (ConvertTo-CollectorBooleanValue -Value (Select-GraphProperty -Object $exchangeOnlineState -Name 'Connected') -Default $false)
    $exchangeOnlineConnected = [bool](
        $exchangeOnlineConnectedInRuntime -or
        (Get-CollectorConnectionFlag -Context $Context -WorkloadName 'ExchangeOnline')
    )

    if (-not $exchangeOnlineConnected) {
        throw 'Exchange Online module is not connected. Set ConnectedModules.ExchangeOnline = $true before calling this function.'
    }

    $cache = Get-CollectorCache -Context $Context
    $cacheKey = 'EXOEvidence'
    if ($cache.Contains($cacheKey)) {
        return $cache[$cacheKey]
    }

    $result = [ordered]@{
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
        CollectionWarnings         = @()
        CollectionWarningDetails   = @()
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
        ConnectionState             = if ($exchangeOnlineConnected) { 'Connected' } else { 'Disconnected' }
        CollectedAtUtc              = ''
        CoverageState               = 'Unknown'
    }

    $sharedGraphEvidence = Get-ContextSharedGraphEvidence -Context $Context
    if ($null -eq $sharedGraphEvidence) {
        $sharedGraphEvidence = Get-SharedGraphEvidence -Context $Context
    }

    try {
        $result.AntiPhishPolicies = @(Get-AntiPhishPolicy -ErrorAction Stop)
        $result.AntiPhishCollected = $true
    }
    catch {
        $result.CollectionWarningDetails = Add-CollectionWarning `
            -Warnings $result.CollectionWarningDetails `
            -Context 'Get-TargetedEXOEvidence.AntiPhishPolicies' `
            -Source 'Get-AntiPhishPolicy' `
            -ErrorRecord $_
    }

    try {
        $result.ContentFilterPolicies = @(Get-HostedContentFilterPolicy -ErrorAction Stop)
        $result.ContentFilterCollected = $true
    }
    catch {
        $result.CollectionWarningDetails = Add-CollectionWarning `
            -Warnings $result.CollectionWarningDetails `
            -Context 'Get-TargetedEXOEvidence.ContentFilterPolicies' `
            -Source 'Get-HostedContentFilterPolicy' `
            -ErrorRecord $_
    }

    try {
        $result.SafeLinksPolicy = @(Get-SafeLinksPolicy -ErrorAction Stop)
        $result.SafeLinksCollected = $true
    }
    catch {
        $result.CollectionWarningDetails = Add-CollectionWarning `
            -Warnings $result.CollectionWarningDetails `
            -Context 'Get-TargetedEXOEvidence.SafeLinksPolicy' `
            -Source 'Get-SafeLinksPolicy' `
            -ErrorRecord $_
    }

    try {
        $result.SafeAttachmentsPolicy = @(Get-SafeAttachmentPolicy -ErrorAction Stop)
        $result.SafeAttachmentsCollected = $true
    }
    catch {
        $result.CollectionWarningDetails = Add-CollectionWarning `
            -Warnings $result.CollectionWarningDetails `
            -Context 'Get-TargetedEXOEvidence.SafeAttachmentsPolicy' `
            -Source 'Get-SafeAttachmentPolicy' `
            -ErrorRecord $_
    }

    try {
        $result.DkimConfig = @(Get-DkimSigningConfig -ErrorAction Stop)
        $result.DkimCollected = $true
    }
    catch {
        $result.CollectionWarningDetails = Add-CollectionWarning `
            -Warnings $result.CollectionWarningDetails `
            -Context 'Get-TargetedEXOEvidence.DkimConfig' `
            -Source 'Get-DkimSigningConfig' `
            -ErrorRecord $_
    }

    try {
        $result.OrgConfig = Get-OrganizationConfig -ErrorAction Stop
        $result.OrgConfigCollected = $true
    }
    catch {
        $result.CollectionWarningDetails = Add-CollectionWarning `
            -Warnings $result.CollectionWarningDetails `
            -Context 'Get-TargetedEXOEvidence.OrgConfig' `
            -Source 'Get-OrganizationConfig' `
            -ErrorRecord $_
    }

    try {
        $result.AuthPolicies = @(Get-AuthenticationPolicy -ErrorAction Stop)
        $result.AuthPoliciesCollected = $true
    }
    catch {
        $result.CollectionWarningDetails = Add-CollectionWarning `
            -Warnings $result.CollectionWarningDetails `
            -Context 'Get-TargetedEXOEvidence.AuthPolicies' `
            -Source 'Get-AuthenticationPolicy' `
            -ErrorRecord $_
    }

    try {
        $result.RemoteDomains = @(Get-RemoteDomain -ErrorAction Stop)
        $result.RemoteDomainsCollected = $true
    }
    catch {
        $result.CollectionWarningDetails = Add-CollectionWarning `
            -Warnings $result.CollectionWarningDetails `
            -Context 'Get-TargetedEXOEvidence.RemoteDomains' `
            -Source 'Get-RemoteDomain' `
            -ErrorRecord $_
    }

    try {
        $result.InboundConnectors = @(Get-InboundConnector -ErrorAction Stop)
        $result.InboundConnectorsCollected = $true
    }
    catch {
        $result.CollectionWarningDetails = Add-CollectionWarning `
            -Warnings $result.CollectionWarningDetails `
            -Context 'Get-TargetedEXOEvidence.InboundConnectors' `
            -Source 'Get-InboundConnector' `
            -ErrorRecord $_
    }

    try {
        $result.AdminAuditConfig = Get-AdminAuditLogConfig -ErrorAction Stop
        $result.AdminAuditCollected = $true
    }
    catch {
        $result.CollectionWarningDetails = Add-CollectionWarning `
            -Warnings $result.CollectionWarningDetails `
            -Context 'Get-TargetedEXOEvidence.AdminAuditConfig' `
            -Source 'Get-AdminAuditLogConfig' `
            -ErrorRecord $_
    }

    try {
        $result.TransportConfig = Get-TransportConfig -ErrorAction Stop
        $result.TransportConfigCollected = $true
    }
    catch {
        $result.CollectionWarningDetails = Add-CollectionWarning `
            -Warnings $result.CollectionWarningDetails `
            -Context 'Get-TargetedEXOEvidence.TransportConfig' `
            -Source 'Get-TransportConfig' `
            -ErrorRecord $_
    }

    try {
        $result.TransportRules = @(Get-TransportRule -ErrorAction Stop)
        $result.TransportRulesCollected = $true
    }
    catch {
        $result.CollectionWarningDetails = Add-CollectionWarning `
            -Warnings $result.CollectionWarningDetails `
            -Context 'Get-TargetedEXOEvidence.TransportRules' `
            -Source 'Get-TransportRule' `
            -ErrorRecord $_
    }

    try {
        $result.OutboundSpamPolicy = @(Get-HostedOutboundSpamFilterPolicy -ErrorAction Stop)
        $result.OutboundSpamCollected = $true
    }
    catch {
        $result.CollectionWarningDetails = Add-CollectionWarning `
            -Warnings $result.CollectionWarningDetails `
            -Context 'Get-TargetedEXOEvidence.OutboundSpamPolicy' `
            -Source 'Get-HostedOutboundSpamFilterPolicy' `
            -ErrorRecord $_
    }

    try {
        $result.QuarantinePolicies = @(Get-QuarantinePolicy -ErrorAction Stop)
        $result.QuarantineCollected = $true
    }
    catch {
        $result.CollectionWarningDetails = Add-CollectionWarning `
            -Warnings $result.CollectionWarningDetails `
            -Context 'Get-TargetedEXOEvidence.QuarantinePolicies' `
            -Source 'Get-QuarantinePolicy' `
            -ErrorRecord $_
    }

    if ($null -ne $sharedGraphEvidence -and (ConvertTo-CollectorBooleanValue -Value (Select-GraphProperty -Object $sharedGraphEvidence -Name 'MailSecurityGroupsCollected') -Default $false)) {
        $result.MailSecGroups = @(Get-CleanArray -Items (Select-GraphProperty -Object $sharedGraphEvidence -Name 'MailSecurityGroups'))
        $result.MailSecGroupsCollected = $true
    }
    else {
        $result.CollectionWarningDetails = Add-CollectionWarning `
            -Warnings $result.CollectionWarningDetails `
            -Context 'Get-TargetedEXOEvidence.MailSecGroups' `
            -Source 'SharedGraphEvidence' `
            -Message 'Mail-enabled security group data was unavailable in the shared Graph evidence payload.'
    }

    if ($null -ne $sharedGraphEvidence -and (ConvertTo-CollectorBooleanValue -Value (Select-GraphProperty -Object $sharedGraphEvidence -Name 'MemberUsersCollected') -Default $false)) {
        $result.AllUsers = @(Get-CleanArray -Items (Select-GraphProperty -Object $sharedGraphEvidence -Name 'MemberUsers'))
        $result.AllUsersCollected = $true
    }
    else {
        $result.CollectionWarningDetails = Add-CollectionWarning `
            -Warnings $result.CollectionWarningDetails `
            -Context 'Get-TargetedEXOEvidence.AllUsers' `
            -Source 'SharedGraphEvidence' `
            -Message 'Member-user data was unavailable in the shared Graph evidence payload.'
    }

    $result.EXOCollected = `
        $result.AntiPhishCollected -or
        $result.ContentFilterCollected -or
        $result.SafeLinksCollected -or
        $result.SafeAttachmentsCollected -or
        $result.DkimCollected -or
        $result.OrgConfigCollected -or
        $result.AuthPoliciesCollected -or
        $result.RemoteDomainsCollected -or
        $result.InboundConnectorsCollected -or
        $result.AdminAuditCollected -or
        $result.TransportConfigCollected -or
        $result.TransportRulesCollected -or
        $result.OutboundSpamCollected -or
        $result.QuarantineCollected -or
        $result.MailSecGroupsCollected -or
        $result.AllUsersCollected

    $result.CollectedAtUtc = Get-CollectorUtcTimestamp
    $result.CoverageState = if ($result.EXOCollected) { if (@($result.CollectionWarningDetails).Count -gt 0) { 'Partial' } else { 'Complete' } } else { 'Unavailable' }
    $result.CollectionWarningDetails = @(Merge-CollectionWarnings -Warnings $result.CollectionWarningDetails)
    $result.CollectionWarnings = @(Format-CollectionWarnings -Warnings $result.CollectionWarningDetails)
    $exoEvidence = [pscustomobject]$result
    $cache[$cacheKey] = $exoEvidence
    return $exoEvidence
}

function Get-TargetedSPOEvidence {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$Context
    )

    $connectedModules = Select-GraphProperty -Object $Context -Name 'ConnectedModules'
    $sharePointOnlineState = Select-GraphProperty -Object $connectedModules -Name 'SharePointOnline'
    $sharePointOnlineConnected = `
        (ConvertTo-CollectorBooleanValue -Value $sharePointOnlineState -Default $false) -or
        (ConvertTo-CollectorBooleanValue -Value (Select-GraphProperty -Object $sharePointOnlineState -Name 'Connected') -Default $false)

    if (-not $sharePointOnlineConnected) {
        throw 'SharePoint Online module is not connected. Set ConnectedModules.SharePointOnline = $true before calling this function.'
    }

    $cache = Get-CollectorCache -Context $Context
    $cacheKey = 'SPOEvidence'
    if ($cache.Contains($cacheKey)) {
        return $cache[$cacheKey]
    }

    $result = [ordered]@{
        SPOCollected                      = $false
        SPOTenantCollected                = $false
        SiteListCollected                 = $false
        SensitivityLabelsCollected        = $false
        SharePointAdminRoleQuerySucceeded = $false
        SharePointAdminRoleQueryError     = ''
        DlpPoliciesCollected              = $false
        AuditLogAccessible                = $false
        SiteInventoryPartial              = $false
        SiteInventoryCoverageState        = 'Unknown'
        SiteInventorySourceCommand        = ''
        SiteInventoryCollectedAtUtc       = ''
        CollectionWarnings                = @()
        CollectionWarningDetails          = @()
        CollectionProvenance              = @()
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
        SharePointAdminRoleNames          = @()
        SharePointAdminRoleMembers        = @()
        DlpPolicies                       = @()
        DlpCollectionNote                 = ''
        ConnectionState                   = if ($sharePointOnlineConnected) { 'Connected' } else { 'Disconnected' }
        CollectedAtUtc                    = ''
        CoverageState                     = 'Unknown'
    }

    $sharedGraphEvidence = Get-ContextSharedGraphEvidence -Context $Context
    if ($null -eq $sharedGraphEvidence) {
        $sharedGraphEvidence = Get-SharedGraphEvidence -Context $Context
    }

    try {
        $result.SPOTenant = Get-SPOTenant -ErrorAction Stop
        $result.SharingCapability = [string](Select-GraphProperty -Object $result.SPOTenant -Name 'SharingCapability')
        $result.DefaultSharingLinkType = [string](Select-GraphProperty -Object $result.SPOTenant -Name 'DefaultSharingLinkType')
        $result.RequireAnonymousLinksExpireInDays = Select-GraphProperty -Object $result.SPOTenant -Name 'RequireAnonymousLinksExpireInDays'
        $result.ConditionalAccessPolicy = [string](Select-GraphProperty -Object $result.SPOTenant -Name 'ConditionalAccessPolicy')
        $result.DisallowInfectedFileDownload = ConvertTo-CollectorBooleanValue -Value (Select-GraphProperty -Object $result.SPOTenant -Name 'DisallowInfectedFileDownload') -Default $null
        $result.ExternalUserExpirationRequired = ConvertTo-CollectorBooleanValue -Value (Select-GraphProperty -Object $result.SPOTenant -Name 'ExternalUserExpirationRequired') -Default $null
        $result.ExternalUserExpireInDays = Select-GraphProperty -Object $result.SPOTenant -Name 'ExternalUserExpireInDays'
        $result.SPOTenantCollected = $true
    }
    catch {
        $result.CollectionWarningDetails = Add-CollectionWarning `
            -Warnings $result.CollectionWarningDetails `
            -Context 'Get-TargetedSPOEvidence.SPOTenant' `
            -Source 'Get-SPOTenant' `
            -ErrorRecord $_
    }

    try {
        $siteInventory = Get-SPOCompleteSiteInventory
        $result.SPOSites = @($siteInventory.Sites)
        $result.SiteListCollected = [bool]$siteInventory.Collected
        $result.SiteInventoryPartial = [bool]$siteInventory.IsPartial
        $result.SiteInventoryCoverageState = if ($siteInventory.Collected) { if ($siteInventory.IsPartial) { 'Partial' } else { 'Complete' } } else { 'Unavailable' }
        $result.SiteInventorySourceCommand = [string]$siteInventory.SourceCommand
        $result.SiteInventoryCollectedAtUtc = [string]$siteInventory.CollectedAtUtc
        $result.CollectionWarningDetails = @((Merge-CollectionWarnings -Warnings (@($result.CollectionWarningDetails) + @($siteInventory.WarningDetails))))
    }
    catch {
        $result.CollectionWarningDetails = Add-CollectionWarning `
            -Warnings $result.CollectionWarningDetails `
            -Context 'Get-TargetedSPOEvidence.SPOSites' `
            -Source 'Get-SPOCompleteSiteInventory' `
            -ErrorRecord $_
        $result.SiteInventoryCoverageState = 'Unavailable'
    }

    if ($null -ne $sharedGraphEvidence -and (ConvertTo-CollectorBooleanValue -Value (Select-GraphProperty -Object $sharedGraphEvidence -Name 'SensitivityLabelsCollected') -Default $false)) {
        $result.SensitivityLabels = @(Get-CleanArray -Items (Select-GraphProperty -Object $sharedGraphEvidence -Name 'SensitivityLabels'))
        $result.SensitivityLabelsCollected = $true
        $result.CollectionProvenance += @(
            [pscustomobject][ordered]@{
                Context            = 'Get-TargetedSPOEvidence.SensitivityLabels'
                Source             = 'SharedGraphEvidence'
                Operation          = 'Get-SharedGraphEvidence'
                CollectedAtUtc     = [string](Select-GraphProperty -Object $sharedGraphEvidence -Name 'CollectedAtUtc')
                CollectionComplete = $true
                UsesBetaEndpoint   = $true
                Notes              = 'Sensitivity label collection uses Microsoft Graph beta endpoint.'
            }
        )
    }
    else {
        $result.CollectionWarningDetails = Add-CollectionWarning `
            -Warnings $result.CollectionWarningDetails `
            -Context 'Get-TargetedSPOEvidence.SensitivityLabels' `
            -Source 'SharedGraphEvidence' `
            -Message 'Sensitivity label data was unavailable in the shared Graph evidence payload.'
    }

    if ($null -ne $sharedGraphEvidence -and (ConvertTo-CollectorBooleanValue -Value (Select-GraphProperty -Object $sharedGraphEvidence -Name 'SharePointAdminRoleCollected') -Default $false)) {
        $result.SharePointAdminRoleNames = @(Get-UniqueStringArray -Items (Select-GraphProperty -Object $sharedGraphEvidence -Name 'SharePointAdminRoleNames'))
        $result.SharePointAdminRoleMembers = @(Get-CleanArray -Items (Select-GraphProperty -Object $sharedGraphEvidence -Name 'SharePointAdminRoleMembers'))
        $result.SharePointAdminRoleQuerySucceeded = $true
    }
    else {
        $result.SharePointAdminRoleQueryError = 'SharePoint administrator role membership data was unavailable in the shared Graph evidence payload.'
    }

    $result.DlpCollectionNote = 'DLP policy data requires Security & Compliance PowerShell (Get-DlpCompliancePolicy). Graph API coverage pending.'
    $result.CollectionWarningDetails = Add-CollectionWarning `
        -Warnings $result.CollectionWarningDetails `
        -Context 'Get-TargetedSPOEvidence.DlpPolicies' `
        -Source 'Security & Compliance PowerShell' `
        -Message 'DLP policy data was not collected. Graph coverage is incomplete and Security & Compliance PowerShell was not used.'

    try {
        Invoke-GraphRequestWithRetry -Method GET -Uri 'v1.0/security/auditLog/queries' | Out-Null
        $result.AuditLogAccessible = $true
    }
    catch {
        $result.CollectionWarningDetails = Add-CollectionWarning `
            -Warnings $result.CollectionWarningDetails `
            -Context 'Get-TargetedSPOEvidence.AuditLogAccessible' `
            -Source 'v1.0/security/auditLog/queries' `
            -ErrorRecord $_
    }

    if (-not [string]::IsNullOrWhiteSpace($result.SiteInventorySourceCommand)) {
        $result.CollectionProvenance += @(
            [pscustomobject][ordered]@{
                Context            = 'Get-TargetedSPOEvidence.SPOSites'
                Source             = $result.SiteInventorySourceCommand
                Operation          = 'Get-SPOSite'
                CollectedAtUtc     = $result.SiteInventoryCollectedAtUtc
                CollectionComplete = (-not $result.SiteInventoryPartial)
                UsesBetaEndpoint   = $false
                Notes              = if ($result.SiteInventoryPartial) { 'Partial SharePoint site inventory only.' } else { 'Complete SharePoint site inventory collected.' }
            }
        )
    }

    $result.SPOCollected = `
        $result.SPOTenantCollected -or
        $result.SiteListCollected -or
        $result.SensitivityLabelsCollected -or
        $result.AuditLogAccessible

    $result.CollectedAtUtc = Get-CollectorUtcTimestamp
    $result.CoverageState = if ($result.SPOCollected) { if ($result.SiteInventoryPartial -or @($result.CollectionWarningDetails).Count -gt 0) { 'Partial' } else { 'Complete' } } else { 'Unavailable' }
    $result.CollectionWarningDetails = @(Merge-CollectionWarnings -Warnings $result.CollectionWarningDetails)
    $result.CollectionWarnings = @(Format-CollectionWarnings -Warnings $result.CollectionWarningDetails)
    $spoEvidence = [pscustomobject]$result
    $cache[$cacheKey] = $spoEvidence
    return $spoEvidence
}

function Get-TargetedTeamsEvidence {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$Context
    )

    $connectedModules = Select-GraphProperty -Object $Context -Name 'ConnectedModules'
    $microsoftTeamsState = Select-GraphProperty -Object $connectedModules -Name 'MicrosoftTeams'
    $teamsState = Select-GraphProperty -Object $connectedModules -Name 'Teams'
    $microsoftTeamsConnected = `
        (ConvertTo-CollectorBooleanValue -Value $microsoftTeamsState -Default $false) -or
        (ConvertTo-CollectorBooleanValue -Value (Select-GraphProperty -Object $microsoftTeamsState -Name 'Connected') -Default $false)
    $teamsConnected = `
        (ConvertTo-CollectorBooleanValue -Value $teamsState -Default $false) -or
        (ConvertTo-CollectorBooleanValue -Value (Select-GraphProperty -Object $teamsState -Name 'Connected') -Default $false)

    if (-not ($microsoftTeamsConnected -or $teamsConnected)) {
        throw 'Microsoft Teams module is not connected. Set ConnectedModules.Teams or ConnectedModules.MicrosoftTeams = $true before calling this function.'
    }

    $cache = Get-CollectorCache -Context $Context
    $cacheKey = 'TeamsEvidence'
    if ($cache.Contains($cacheKey)) {
        return $cache[$cacheKey]
    }

    $result = [ordered]@{
        TeamsCollected          = $false
        ClientConfigCollected   = $false
        FederationCollected     = $false
        GuestMessagingCollected = $false
        MeetingPolicyCollected  = $false
        MessagingPolicyCollected = $false
        AppPermPolicyCollected  = $false
        AppSetupPolicyCollected = $false
        MeetingConfigCollected  = $false
        CollectionWarnings      = @()
        CollectionWarningDetails = @()
        TeamsClientConfig       = $null
        ExternalAccessPolicy    = $null
        GuestConfig             = $null
        MeetingPolicy           = $null
        MessagingPolicy         = $null
        AppPermPolicy           = $null
        AppSetupPolicy          = $null
        TeamsSettings           = $null
        ConnectionState         = if ($microsoftTeamsConnected -or $teamsConnected) { 'Connected' } else { 'Disconnected' }
        CollectedAtUtc          = ''
        CoverageState           = 'Unknown'
    }

    try {
        $result.TeamsClientConfig = Get-CsTeamsClientConfiguration -ErrorAction Stop
        $result.ClientConfigCollected = $true
    }
    catch {
        $result.CollectionWarningDetails = Add-CollectionWarning `
            -Warnings $result.CollectionWarningDetails `
            -Context 'Get-TargetedTeamsEvidence.TeamsClientConfig' `
            -Source 'Get-CsTeamsClientConfiguration' `
            -ErrorRecord $_
    }

    try {
        $result.ExternalAccessPolicy = Get-CsTenantFederationConfiguration -ErrorAction Stop
        $result.FederationCollected = $true
    }
    catch {
        $result.CollectionWarningDetails = Add-CollectionWarning `
            -Warnings $result.CollectionWarningDetails `
            -Context 'Get-TargetedTeamsEvidence.ExternalAccessPolicy' `
            -Source 'Get-CsTenantFederationConfiguration' `
            -ErrorRecord $_
    }

    try {
        $result.GuestConfig = Get-CsTeamsGuestMessagingConfiguration -ErrorAction Stop
        $result.GuestMessagingCollected = $true
    }
    catch {
        $result.CollectionWarningDetails = Add-CollectionWarning `
            -Warnings $result.CollectionWarningDetails `
            -Context 'Get-TargetedTeamsEvidence.GuestConfig' `
            -Source 'Get-CsTeamsGuestMessagingConfiguration' `
            -ErrorRecord $_
    }

    try {
        $result.MeetingPolicy = Get-CsTeamsMeetingPolicy -Identity Global -ErrorAction Stop
        $result.MeetingPolicyCollected = $true
    }
    catch {
        $result.CollectionWarningDetails = Add-CollectionWarning `
            -Warnings $result.CollectionWarningDetails `
            -Context 'Get-TargetedTeamsEvidence.MeetingPolicy' `
            -Source 'Get-CsTeamsMeetingPolicy -Identity Global' `
            -ErrorRecord $_
    }

    try {
        $result.MessagingPolicy = Get-CsTeamsMessagingPolicy -Identity Global -ErrorAction Stop
        $result.MessagingPolicyCollected = $true
    }
    catch {
        $result.CollectionWarningDetails = Add-CollectionWarning `
            -Warnings $result.CollectionWarningDetails `
            -Context 'Get-TargetedTeamsEvidence.MessagingPolicy' `
            -Source 'Get-CsTeamsMessagingPolicy -Identity Global' `
            -ErrorRecord $_
    }

    try {
        $result.AppPermPolicy = Get-CsTeamsAppPermissionPolicy -Identity Global -ErrorAction Stop
        $result.AppPermPolicyCollected = $true
    }
    catch {
        $result.CollectionWarningDetails = Add-CollectionWarning `
            -Warnings $result.CollectionWarningDetails `
            -Context 'Get-TargetedTeamsEvidence.AppPermPolicy' `
            -Source 'Get-CsTeamsAppPermissionPolicy -Identity Global' `
            -ErrorRecord $_
    }

    try {
        $result.AppSetupPolicy = Get-CsTeamsAppSetupPolicy -Identity Global -ErrorAction Stop
        $result.AppSetupPolicyCollected = $true
    }
    catch {
        $result.CollectionWarningDetails = Add-CollectionWarning `
            -Warnings $result.CollectionWarningDetails `
            -Context 'Get-TargetedTeamsEvidence.AppSetupPolicy' `
            -Source 'Get-CsTeamsAppSetupPolicy -Identity Global' `
            -ErrorRecord $_
    }

    try {
        $result.TeamsSettings = Get-CsTeamsMeetingConfiguration -ErrorAction Stop
        $result.MeetingConfigCollected = $true
    }
    catch {
        $result.CollectionWarningDetails = Add-CollectionWarning `
            -Warnings $result.CollectionWarningDetails `
            -Context 'Get-TargetedTeamsEvidence.TeamsSettings' `
            -Source 'Get-CsTeamsMeetingConfiguration' `
            -ErrorRecord $_
    }

    $result.TeamsCollected = `
        $result.ClientConfigCollected -or
        $result.FederationCollected -or
        $result.GuestMessagingCollected -or
        $result.MeetingPolicyCollected -or
        $result.MessagingPolicyCollected -or
        $result.AppPermPolicyCollected -or
        $result.AppSetupPolicyCollected -or
        $result.MeetingConfigCollected

    $result.CollectedAtUtc = Get-CollectorUtcTimestamp
    $result.CoverageState = if ($result.TeamsCollected) { if (@($result.CollectionWarningDetails).Count -gt 0) { 'Partial' } else { 'Complete' } } else { 'Unavailable' }
    $result.CollectionWarningDetails = @(Merge-CollectionWarnings -Warnings $result.CollectionWarningDetails)
    $result.CollectionWarnings = @(Format-CollectionWarnings -Warnings $result.CollectionWarningDetails)
    $teamsEvidence = [pscustomobject]$result
    $cache[$cacheKey] = $teamsEvidence
    return $teamsEvidence
}

function Get-TargetedDefenderEvidence {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$Context
    )

    $cache = Get-CollectorCache -Context $Context
    $cacheKey = 'DefenderEvidence'
    if ($cache.Contains($cacheKey)) {
        return $cache[$cacheKey]
    }

    $connectedModules = Select-GraphProperty -Object $Context -Name 'ConnectedModules'
    $exchangeOnlineState = Select-GraphProperty -Object $connectedModules -Name 'ExchangeOnline'
    $exchangeOnlineConnectedInRuntime = `
        (ConvertTo-CollectorBooleanValue -Value $exchangeOnlineState -Default $false) -or
        (ConvertTo-CollectorBooleanValue -Value (Select-GraphProperty -Object $exchangeOnlineState -Name 'Connected') -Default $false)
    $exchangeOnlineConnected = [bool](`
        $exchangeOnlineConnectedInRuntime -or `
        (Get-CollectorConnectionFlag -Context $Context -WorkloadName 'ExchangeOnline')`
    )

    $result = [ordered]@{
        DefenderCollected        = $false
        SecureScoreCollected     = $false
        ControlProfilesCollected = $false
        PresetPoliciesCollected  = $false
        AtpPolicyCollected       = $false
        ZapCollected             = $false
        CollectionWarnings       = @()
        CollectionWarningDetails = @()
        SecureScore              = $null
        CurrentScore             = $null
        MaxScore                 = $null
        AverageComparativeScores = @()
        ControlProfiles          = @()
        PresetPolicies           = @()
        AtpPolicy                = $null
        ZapPolicy                = $null
        ExchangeOnlineConnected  = [bool]$exchangeOnlineConnected
        ExchangeEvidenceAvailable = $false
        ExchangeEvidencePartial   = $false
        ExchangeEvidenceSource    = if ($exchangeOnlineConnectedInRuntime) { 'ExchangeOnlineContext' } elseif ($exchangeOnlineConnected) { 'ExchangeOnlineConnectedElsewhereInRun' } else { 'GraphOnly' }
        ExchangeEvidenceState     = 'NotCollected'
        CollectedAtUtc           = ''
        CoverageState            = 'Unknown'
    }

    try {
        $secureScoreResponse = Invoke-GraphRequestWithRetry -Method GET -Uri "v1.0/security/secureScores?`$top=1"
        $result.SecureScore = @((Get-GraphResponseItems -Response $secureScoreResponse))[0]
        if ($null -ne $result.SecureScore) {
            $result.CurrentScore = Select-GraphProperty -Object $result.SecureScore -Name 'currentScore'
            $result.MaxScore = Select-GraphProperty -Object $result.SecureScore -Name 'maxScore'
            $result.AverageComparativeScores = @(ConvertTo-CollectorObjectArray -InputObject (Select-GraphProperty -Object $result.SecureScore -Name 'averageComparativeScores'))
            $result.SecureScoreCollected = $true
        }
        else {
            $result.CollectionWarningDetails = Add-CollectionWarning `
                -Warnings $result.CollectionWarningDetails `
                -Context 'Get-TargetedDefenderEvidence.SecureScore' `
                -Source "v1.0/security/secureScores?`$top=1" `
                -Message 'Secure Score API returned no data. The tenant may not have Secure Score enabled or the account lacks the required permissions.'
        }
    }
    catch {
        $result.CollectionWarningDetails = Add-CollectionWarning `
            -Warnings $result.CollectionWarningDetails `
            -Context 'Get-TargetedDefenderEvidence.SecureScore' `
            -Source "v1.0/security/secureScores?`$top=1" `
            -ErrorRecord $_
    }

    try {
        $result.ControlProfiles = @(Invoke-GraphCollectionRequest -Uri "v1.0/security/secureScoreControlProfiles?`$select=id,title,maxScore,currentScore,controlCategory,implementationStatus")
        $result.ControlProfilesCollected = $true
    }
    catch {
        $result.CollectionWarningDetails = Add-CollectionWarning `
            -Warnings $result.CollectionWarningDetails `
            -Context 'Get-TargetedDefenderEvidence.ControlProfiles' `
            -Source "v1.0/security/secureScoreControlProfiles?`$select=id,title,maxScore,currentScore,controlCategory,implementationStatus" `
            -ErrorRecord $_
    }

    if ($exchangeOnlineConnectedInRuntime) {
        try {
            $result.PresetPolicies = @(Get-EOPProtectionPolicyRule -ErrorAction Stop)
            $result.PresetPoliciesCollected = $true
        }
        catch {
            $result.CollectionWarningDetails = Add-CollectionWarning `
                -Warnings $result.CollectionWarningDetails `
                -Context 'Get-TargetedDefenderEvidence.PresetPolicies' `
                -Source 'Get-EOPProtectionPolicyRule' `
                -ErrorRecord $_
        }
    }
    elseif ($exchangeOnlineConnected) {
        $result.CollectionWarningDetails = Add-CollectionWarning `
            -Warnings $result.CollectionWarningDetails `
            -Context 'Get-TargetedDefenderEvidence.PresetPolicies' `
            -Source 'ExchangeOnlineConnectedElsewhereInRun' `
            -Message 'Exchange Online was connected elsewhere in this assessment run, but Defender supplemental preset policy evidence was unavailable in the current collection context.'
    }
    else {
        $result.CollectionWarningDetails = Add-CollectionWarning `
            -Warnings $result.CollectionWarningDetails `
            -Context 'Get-TargetedDefenderEvidence.PresetPolicies' `
            -Source 'ExchangeOnline' `
            -Message 'Exchange Online module not connected in this collection context. Preset security policy data unavailable.'
    }

    if ($exchangeOnlineConnectedInRuntime) {
        try {
            $result.AtpPolicy = Get-AtpPolicyForO365 -ErrorAction Stop
            $result.AtpPolicyCollected = $true
        }
        catch {
            $result.CollectionWarningDetails = Add-CollectionWarning `
                -Warnings $result.CollectionWarningDetails `
                -Context 'Get-TargetedDefenderEvidence.AtpPolicy' `
                -Source 'Get-AtpPolicyForO365' `
                -ErrorRecord $_
        }
    }
    elseif ($exchangeOnlineConnected) {
        $result.CollectionWarningDetails = Add-CollectionWarning `
            -Warnings $result.CollectionWarningDetails `
            -Context 'Get-TargetedDefenderEvidence.AtpPolicy' `
            -Source 'ExchangeOnlineConnectedElsewhereInRun' `
            -Message 'Exchange Online was connected elsewhere in this assessment run, but ATP policy evidence was unavailable in the current Defender collection context.'
    }

    if ($exchangeOnlineConnectedInRuntime) {
        try {
            $result.ZapPolicy = Get-HostedContentFilterPolicy -Identity Default -ErrorAction Stop
            $result.ZapCollected = $true
        }
        catch {
            $result.CollectionWarningDetails = Add-CollectionWarning `
                -Warnings $result.CollectionWarningDetails `
                -Context 'Get-TargetedDefenderEvidence.ZapPolicy' `
                -Source 'Get-HostedContentFilterPolicy -Identity Default' `
                -ErrorRecord $_
        }
    }
    elseif ($exchangeOnlineConnected) {
        $result.CollectionWarningDetails = Add-CollectionWarning `
            -Warnings $result.CollectionWarningDetails `
            -Context 'Get-TargetedDefenderEvidence.ZapPolicy' `
            -Source 'ExchangeOnlineConnectedElsewhereInRun' `
            -Message 'Exchange Online was connected elsewhere in this assessment run, but ZAP policy evidence was unavailable in the current Defender collection context.'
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
    $result.ExchangeEvidencePartial = [bool]($exchangeOnlineConnected -and (-not (
                $result.PresetPoliciesCollected -and
                $result.AtpPolicyCollected -and
                $result.ZapCollected
            )))
    $result.ExchangeEvidenceState = if (-not $exchangeOnlineConnected) {
        'NotCollected'
    }
    elseif ($result.ExchangeEvidenceAvailable) {
        if ($result.ExchangeEvidencePartial -or @($result.CollectionWarningDetails).Count -gt 0) {
            'PartiallyCollected'
        }
        else {
            'Collected'
        }
    }
    else {
        'LicensedButInaccessible'
    }

    $result.CollectedAtUtc = Get-CollectorUtcTimestamp
    $result.CoverageState = if ($result.DefenderCollected) { if (@($result.CollectionWarningDetails).Count -gt 0) { 'Partial' } else { 'Complete' } } else { 'Unavailable' }
    $result.CollectionWarningDetails = @(Merge-CollectionWarnings -Warnings $result.CollectionWarningDetails)
    $result.CollectionWarnings = @(Format-CollectionWarnings -Warnings $result.CollectionWarningDetails)
    $defenderEvidence = [pscustomobject]$result
    $cache[$cacheKey] = $defenderEvidence
    return $defenderEvidence
}

Export-ModuleMember -Function `
    Get-AssessmentGraphPermissionMap, `
    Get-SharedGraphEvidence, `
    Get-TargetedEXOEvidence, `
    Get-TargetedSPOEvidence, `
    Get-TargetedTeamsEvidence, `
    Get-TargetedDefenderEvidence

