Set-StrictMode -Version Latest

function Get-ContextGraphProperty {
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

function Test-LicenseMatch {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string[]]$Values,
        [Parameter(Mandatory)][string[]]$Patterns
    )

    foreach ($pattern in @($Patterns)) {
        if (@($Values | Where-Object { $_ -like $pattern }).Count -gt 0) {
            return $true
        }
    }

    return $false
}

function Get-AssessmentTenantMetadata {
    [CmdletBinding()]
    param(
        [AllowNull()][object]$GraphContext = $null
    )

    if ($null -eq $GraphContext) {
        $getContext = Get-Command -Name 'Get-MgContext' -ErrorAction SilentlyContinue
        if ($getContext) {
            try {
                $GraphContext = Get-MgContext -ErrorAction Stop
            }
            catch {
                $GraphContext = $null
            }
        }
    }

    $tenantId = ''
    $tenantName = ''
    $primaryDomain = ''

    $graphRequest = Get-Command -Name 'Invoke-MgGraphRequest' -ErrorAction SilentlyContinue
    if ($graphRequest) {
        try {
            $response = Invoke-MgGraphRequest `
                -Method GET `
                -Uri "v1.0/organization?`$select=id,displayName,verifiedDomains" `
                -OutputType PSObject `
                -ErrorAction Stop

            $tenant = @((Get-ContextGraphProperty -Object $response -Name 'value'))[0]
            if ($null -ne $tenant) {
                $tenantId = [string](Get-ContextGraphProperty -Object $tenant -Name 'id')
                $tenantName = [string](Get-ContextGraphProperty -Object $tenant -Name 'displayName')

                foreach ($domain in @((Get-ContextGraphProperty -Object $tenant -Name 'verifiedDomains'))) {
                    if ([bool](Get-ContextGraphProperty -Object $domain -Name 'isDefault')) {
                        $primaryDomain = [string](Get-ContextGraphProperty -Object $domain -Name 'name')
                        break
                    }
                }

                if ([string]::IsNullOrWhiteSpace($primaryDomain)) {
                    $verifiedDomains = @((Get-ContextGraphProperty -Object $tenant -Name 'verifiedDomains'))
                    if ($verifiedDomains.Count -gt 0) {
                        $primaryDomain = [string](Get-ContextGraphProperty -Object $verifiedDomains[0] -Name 'name')
                    }
                }
            }
        }
        catch {
        }
    }

    if ([string]::IsNullOrWhiteSpace($tenantId)) {
        $tenantId = [string](Get-ContextGraphProperty -Object $GraphContext -Name 'TenantId')
    }

    [pscustomobject]@{
        TenantId     = $tenantId
        TenantName   = $tenantName
        PrimaryDomain = $primaryDomain
    }
}

function Get-M365LicenseProfile {
    [CmdletBinding()]
    param(
        [AllowNull()][object]$GraphContext = $null
    )

    $emptyProfile = [pscustomobject]@{
        RawSkus                    = @()
        HasExchangeOnlinePlan1    = $false
        HasExchangeOnlinePlan2    = $false
        HasSharePointOnlinePlan1  = $false
        HasSharePointOnlinePlan2  = $false
        HasTeams                  = $false
        HasDefenderForOffice365P1 = $false
        HasDefenderForOffice365P2 = $false
        HasPurview                = $false
        HasComplianceE3OrHigher   = $false
    }

    $graphRequest = Get-Command -Name 'Invoke-MgGraphRequest' -ErrorAction SilentlyContinue
    if (-not $graphRequest) {
        return $emptyProfile
    }

    try {
        $response = Invoke-MgGraphRequest `
            -Method GET `
            -Uri "v1.0/subscribedSkus?`$select=skuId,skuPartNumber,capabilityStatus,servicePlans" `
            -OutputType PSObject `
            -ErrorAction Stop

        $skuItems = @((Get-ContextGraphProperty -Object $response -Name 'value'))
        if ($skuItems.Count -eq 0 -and $null -ne $response) {
            $skuItems = @($response)
        }

        $rawSkus = @(
            foreach ($sku in @($skuItems)) {
                $servicePlans = @(
                    foreach ($plan in @((Get-ContextGraphProperty -Object $sku -Name 'servicePlans'))) {
                        [pscustomobject]@{
                            ServicePlanId      = [string](Get-ContextGraphProperty -Object $plan -Name 'servicePlanId')
                            ServicePlanName    = [string](Get-ContextGraphProperty -Object $plan -Name 'servicePlanName')
                            ProvisioningStatus = [string](Get-ContextGraphProperty -Object $plan -Name 'provisioningStatus')
                        }
                    }
                )

                [pscustomobject]@{
                    SkuId            = [string](Get-ContextGraphProperty -Object $sku -Name 'skuId')
                    SkuPartNumber    = [string](Get-ContextGraphProperty -Object $sku -Name 'skuPartNumber')
                    CapabilityStatus = [string](Get-ContextGraphProperty -Object $sku -Name 'capabilityStatus')
                    ConsumedUnits    = [int](Get-ContextGraphProperty -Object $sku -Name 'consumedUnits')
                    EnabledUnits     = if ($null -ne (Get-ContextGraphProperty -Object $sku -Name 'prepaidUnits')) {
                        [int](Get-ContextGraphProperty -Object (Get-ContextGraphProperty -Object $sku -Name 'prepaidUnits') -Name 'enabled')
                    }
                    else {
                        0
                    }
                    ServicePlans     = @($servicePlans)
                }
            }
        )

        $activeSkus = @(
            foreach ($sku in @($rawSkus)) {
                $capabilityStatus = [string]$sku.CapabilityStatus
                if ($capabilityStatus -in @('Deleted', 'Suspended')) {
                    continue
                }

                $sku
            }
        )

        $servicePlanNames = @(
            foreach ($sku in @($activeSkus)) {
                foreach ($plan in @($sku.ServicePlans)) {
                    $planName = [string]$plan.ServicePlanName
                    $status = [string]$plan.ProvisioningStatus
                    if ([string]::IsNullOrWhiteSpace($planName) -or $status -in @('Disabled', 'Deleted')) {
                        continue
                    }

                    $planName.ToUpperInvariant()
                }
            }
        ) | Sort-Object -Unique

        $skuPartNumbers = @(
            foreach ($sku in @($activeSkus)) {
                $partNumber = [string]$sku.SkuPartNumber
                if (-not [string]::IsNullOrWhiteSpace($partNumber)) {
                    $partNumber.ToUpperInvariant()
                }
            }
        ) | Sort-Object -Unique

        $licenseValues = @($servicePlanNames + $skuPartNumbers | Sort-Object -Unique)
        $hasExchangeOnlinePlan1 = Test-LicenseMatch -Values $licenseValues -Patterns @('*EXCHANGE_S_STANDARD*', '*EXO_*')
        $hasExchangeOnlinePlan2 = Test-LicenseMatch -Values $licenseValues -Patterns @('*EXCHANGE_S_ENTERPRISE*', '*EXCHANGEENTERPRISE*')
        $hasSharePointOnlinePlan1 = Test-LicenseMatch -Values $licenseValues -Patterns @('*SHAREPOINTSTANDARD*', '*SHAREPOINTLITE*')
        $hasSharePointOnlinePlan2 = Test-LicenseMatch -Values $licenseValues -Patterns @('*SHAREPOINTENTERPRISE*')
        $hasTeams = Test-LicenseMatch -Values $licenseValues -Patterns @('*TEAMS1*', '*MCO_*')

        $hasDefenderForOffice365P1Pattern = Test-LicenseMatch -Values $licenseValues -Patterns @('*ATP_ENTERPRISE*', '*DEFENDER_OFFICE_365_P1*')
        $hasDefenderForOffice365P2Direct = Test-LicenseMatch -Values $licenseValues -Patterns @('*ATP_ENTERPRISE_GOV*', '*DEFENDER_OFFICE_365_P2*')
        $hasMdeAtp = Test-LicenseMatch -Values $licenseValues -Patterns @('*MDEATP*')
        $hasDefenderForOffice365P2 = $hasDefenderForOffice365P2Direct -or ($hasDefenderForOffice365P1Pattern -and $hasMdeAtp)

        $hasPurview = Test-LicenseMatch -Values $licenseValues -Patterns @('*INFORMATION_PROTECTION*', '*AIP_PREMIUM*', '*PURVIEW*')
        $hasCompliance = Test-LicenseMatch -Values $licenseValues -Patterns @('*COMPLIANCE*')
        $hasE3OrHigherSku = Test-LicenseMatch -Values $skuPartNumbers -Patterns @(
            '*ENTERPRISEPACK*',
            '*ENTERPRISEPREMIUM*',
            '*SPE_E3*',
            '*SPE_E5*',
            '*M365_E3*',
            '*M365_E5*',
            '*A3*',
            '*A5*',
            '*G3*',
            '*G5*'
        )

        [pscustomobject]@{
            RawSkus                    = @($rawSkus)
            HasExchangeOnlinePlan1    = [bool]$hasExchangeOnlinePlan1
            HasExchangeOnlinePlan2    = [bool]$hasExchangeOnlinePlan2
            HasSharePointOnlinePlan1  = [bool]$hasSharePointOnlinePlan1
            HasSharePointOnlinePlan2  = [bool]$hasSharePointOnlinePlan2
            HasTeams                  = [bool]$hasTeams
            HasDefenderForOffice365P1 = [bool]$hasDefenderForOffice365P1Pattern
            HasDefenderForOffice365P2 = [bool]$hasDefenderForOffice365P2
            HasPurview                = [bool]$hasPurview
            HasComplianceE3OrHigher   = [bool]($hasCompliance -and $hasE3OrHigherSku)
        }
    }
    catch {
        return $emptyProfile
    }
}


function Get-NormalizedConnectedModules {
    [CmdletBinding()]
    param(
        [AllowNull()]$ConnectedModules = $null,
        [bool]$GraphConnected = $false
    )

    $defaults = [ordered]@{
        Graph              = [bool]$GraphConnected
        ExchangeOnline     = $false
        SharePointOnline   = $false
        Teams              = $false
        MicrosoftTeams     = $false
        Defender           = $false
        SecurityCompliance = $false
    }

    if ($null -eq $ConnectedModules) {
        return [pscustomobject]$defaults
    }

    if ($ConnectedModules -is [System.Collections.IDictionary]) {
        foreach ($key in @($defaults.Keys)) {
            if ($ConnectedModules.Contains($key)) {
                try {
                    $defaults[$key] = [bool]$ConnectedModules[$key]
                }
                catch {
                    $defaults[$key] = $false
                }
            }
        }

        if ($defaults['Teams'] -and -not $defaults['MicrosoftTeams']) {
            $defaults['MicrosoftTeams'] = $true
        }

        if ($defaults['MicrosoftTeams'] -and -not $defaults['Teams']) {
            $defaults['Teams'] = $true
        }

        return [pscustomobject]$defaults
    }

    foreach ($key in @($defaults.Keys)) {
        try {
            $value = $ConnectedModules.$key
            if ($null -ne $value) {
                $defaults[$key] = [bool]$value
            }
        }
        catch {
        }
    }

    if ($defaults['Teams'] -and -not $defaults['MicrosoftTeams']) {
        $defaults['MicrosoftTeams'] = $true
    }

    if ($defaults['MicrosoftTeams'] -and -not $defaults['Teams']) {
        $defaults['Teams'] = $true
    }

    return [pscustomobject]$defaults
}

function Get-NormalizedConnectionResults {
    [CmdletBinding()]
    param(
        [AllowNull()]$ConnectionResults = $null,
        [AllowNull()]$ConnectedModules = $null
    )

    $resultMap = [ordered]@{}
    $defaultWorkloads = @('Graph', 'ExchangeOnline', 'SharePointOnline', 'Teams', 'MicrosoftTeams', 'Defender', 'SecurityCompliance')

    $defaultModuleNames = [ordered]@{
        Graph              = 'Microsoft.Graph'
        ExchangeOnline     = 'ExchangeOnlineManagement'
        SharePointOnline   = 'Microsoft.Online.SharePoint.PowerShell'
        Teams              = 'MicrosoftTeams'
        MicrosoftTeams     = 'MicrosoftTeams'
        Defender           = 'Graph+ExchangeOnline'
        SecurityCompliance = 'ExchangeOnlineManagement'
    }

    foreach ($workload in $defaultWorkloads) {
        $connected = $false
        try {
            if ($null -ne $ConnectedModules) {
                $connected = [bool]$ConnectedModules.$workload
            }
        }
        catch {
            $connected = $false
        }

        $resultMap[$workload] = [pscustomobject]@{
            Workload             = $workload
            Connected            = [bool]$connected
            Attempted            = [bool]$connected
            ModuleName           = [string]$defaultModuleNames[$workload]
            AuthMode             = ''
            Target               = ''
            FailureMessage       = ''
            ExceptionType        = ''
            ReusedSession        = $false
            ResolutionSource     = ''
            IsGuessed            = $false
            CandidateTargets     = @()
            AttemptedAuthMethods = @()
            AttemptFailures      = @()
            TimestampUtc         = ''
            Scopes               = @()
        }
    }

    if ($null -eq $ConnectionResults) {
        return [pscustomobject]$resultMap
    }

    $inputItems = @()
    if ($ConnectionResults -is [System.Collections.IDictionary]) {
        foreach ($key in $ConnectionResults.Keys) {
            $entry = $ConnectionResults[$key]
            if ($null -eq $entry) {
                continue
            }

            $inputItems += [pscustomobject]@{
                Workload = [string]$key
                Entry    = $entry
            }
        }
    }
    else {
        foreach ($entry in @($ConnectionResults)) {
            if ($null -eq $entry) {
                continue
            }

            $workload = ''
            try { $workload = [string]$entry.Workload } catch {}
            if ([string]::IsNullOrWhiteSpace($workload)) {
                continue
            }

            $inputItems += [pscustomobject]@{
                Workload = $workload
                Entry    = $entry
            }
        }
    }

    foreach ($item in @($inputItems)) {
        $workload = [string]$item.Workload
        $entry = $item.Entry
        if ([string]::IsNullOrWhiteSpace($workload)) {
            continue
        }

        $normalized = [ordered]@{}
        foreach ($propertyName in @(
            'Workload','Connected','Attempted','ModuleName','AuthMode','Target','FailureMessage','ExceptionType',
            'ReusedSession','ResolutionSource','IsGuessed','CandidateTargets','AttemptedAuthMethods',
            'AttemptFailures','TimestampUtc','Scopes'
        )) {
            $value = $null
            try { $value = $entry.$propertyName } catch {}
            switch ($propertyName) {
                'Connected' { $normalized[$propertyName] = [bool]$value }
                'Attempted' { $normalized[$propertyName] = [bool]$value }
                'ReusedSession' { $normalized[$propertyName] = [bool]$value }
                'IsGuessed' { $normalized[$propertyName] = [bool]$value }
                'CandidateTargets' { $normalized[$propertyName] = @($value) }
                'AttemptedAuthMethods' { $normalized[$propertyName] = @($value) }
                'AttemptFailures' { $normalized[$propertyName] = @($value) }
                'Scopes' { $normalized[$propertyName] = @($value) }
                'Workload' {
                    $normalized[$propertyName] = if ([string]::IsNullOrWhiteSpace([string]$value)) { $workload } else { [string]$value }
                }
                default {
                    $normalized[$propertyName] = if ($null -eq $value) { '' } else { [string]$value }
                }
            }
        }

        $resultMap[$workload] = [pscustomobject]$normalized
    }

    if ($resultMap.Contains('Teams') -and $resultMap.Contains('MicrosoftTeams')) {
        if (-not [bool]$resultMap['MicrosoftTeams'].Connected -and [bool]$resultMap['Teams'].Connected) {
            $resultMap['MicrosoftTeams'] = $resultMap['Teams']
        }
        elseif (-not [bool]$resultMap['Teams'].Connected -and [bool]$resultMap['MicrosoftTeams'].Connected) {
            $resultMap['Teams'] = $resultMap['MicrosoftTeams']
        }

        $resultMap['Teams'].Workload = 'Teams'
        $resultMap['MicrosoftTeams'].Workload = 'MicrosoftTeams'
        if ([string]::IsNullOrWhiteSpace([string]$resultMap['Teams'].ModuleName)) {
            $resultMap['Teams'].ModuleName = 'MicrosoftTeams'
        }
        if ([string]::IsNullOrWhiteSpace([string]$resultMap['MicrosoftTeams'].ModuleName)) {
            $resultMap['MicrosoftTeams'].ModuleName = 'MicrosoftTeams'
        }
    }

    if ($resultMap.Contains('Defender')) {
        $graphConnected = $false
        try { $graphConnected = [bool]$resultMap['Graph'].Connected } catch {}
        $exoConnected = $false
        try { $exoConnected = [bool]$resultMap['ExchangeOnline'].Connected } catch {}
        if (-not [bool]$resultMap['Defender'].Connected) {
            $resultMap['Defender'].Connected = [bool]$graphConnected
        }
        if (-not [bool]$resultMap['Defender'].Attempted) {
            $resultMap['Defender'].Attempted = [bool]($graphConnected -or $exoConnected)
        }
        if ([string]::IsNullOrWhiteSpace([string]$resultMap['Defender'].ModuleName)) {
            $resultMap['Defender'].ModuleName = 'Graph+ExchangeOnline'
        }
        if ([string]::IsNullOrWhiteSpace([string]$resultMap['Defender'].AuthMode) -and [bool]$resultMap['Defender'].Attempted) {
            $resultMap['Defender'].AuthMode = 'Derived'
        }
    }

    return [pscustomobject]$resultMap
}

function Get-NormalizedDeliverablePolicy {
    [CmdletBinding()]
    param(
        [AllowNull()]$DeliverablePolicy = $null
    )

    $defaults = [ordered]@{
        ExecutionMode                     = 'BestEffort'
        WithholdScoreOnEngineFailure      = $true
        WithholdScoreOnCoverageGap        = $true
        AllowHtmlDelivery                 = $true
        AllowWorkbookDelivery             = $true
        AllowJsonDelivery                 = $true
        PublishJsonAlways                 = $true
        PublishWorkbookWhenDegraded       = $true
        PublishHtmlWhenDegraded           = $true
        RequireFullCoverageForDeliverable = $false
        PublishScoreWhenWithheld          = $false
        ScorePublishDependsOnScoringMode  = $false
    }

    if ($null -eq $DeliverablePolicy) {
        return [pscustomobject]$defaults
    }

    foreach ($key in @($defaults.Keys)) {
        try {
            $value = $DeliverablePolicy.$key
            if ($null -eq $value) {
                continue
            }

            switch ($key) {
                'ExecutionMode' {
                    $mode = [string]$value
                    if ($mode -in @('Strict', 'BestEffort')) {
                        $defaults[$key] = $mode
                    }
                }
                default {
                    $defaults[$key] = [bool]$value
                }
            }
        }
        catch {
        }
    }

    return [pscustomobject]$defaults
}

function Get-NormalizedEvidencePolicy {
    [CmdletBinding()]
    param(
        [AllowNull()]$EvidencePolicy = $null
    )

    $defaults = [ordered]@{
        MarkBetaSources          = $true
        MarkIncompleteCollection = $true
        RequireCoverageMetadata  = $true
        RequireEvidenceQuality   = $true
    }

    if ($null -eq $EvidencePolicy) {
        return [pscustomobject]$defaults
    }

    foreach ($key in @($defaults.Keys)) {
        try {
            $value = $EvidencePolicy.$key
            if ($null -ne $value) {
                $defaults[$key] = [bool]$value
            }
        }
        catch {
        }
    }

    return [pscustomobject]$defaults
}

function New-AssessmentContext {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowNull()][object]$GraphContext,
        [Parameter(Mandatory)][string]$TenantId,
        [Parameter(Mandatory)][string]$TenantName,
        [string]$TenantPrimaryDomain,
        [Parameter(Mandatory)][string]$OutputPath,
        [Parameter(Mandatory)][string]$RawOutputPath,
        [Parameter(Mandatory)][string]$HtmlOutputPath,
        [Parameter(Mandatory)][hashtable]$RemediationMap,
        [AllowNull()]$ConnectedModules = $null,
        [AllowNull()]$ConnectionResults = $null,
        [ValidateSet('Strict','BestEffort')][string]$ExecutionMode = 'BestEffort',
        [ValidateSet('Strict','BestEffort')][string]$ScoringMode = 'BestEffort',
        [AllowNull()]$DeliverablePolicy = $null,
        [AllowNull()]$EvidencePolicy = $null
    )

    $m365LicenseInfo = Get-M365LicenseProfile -GraphContext $GraphContext
    $createdAtUtc = [System.DateTime]::UtcNow.ToString('o')
    $cache = [ordered]@{}

    $graphConnectedState = if ($null -ne $ConnectedModules -and $ConnectedModules -is [System.Collections.IDictionary] -and $ConnectedModules.Contains('Graph')) {
        [bool]$ConnectedModules['Graph']
    } elseif ($null -ne $ConnectedModules -and $null -ne $ConnectedModules.Graph) {
        [bool]$ConnectedModules.Graph
    } else {
        $true
    }
    $normalizedConnectedModules = Get-NormalizedConnectedModules -ConnectedModules $ConnectedModules -GraphConnected $graphConnectedState
    $normalizedConnectionResults = Get-NormalizedConnectionResults -ConnectionResults $ConnectionResults -ConnectedModules $normalizedConnectedModules
    $normalizedDeliverablePolicy = Get-NormalizedDeliverablePolicy -DeliverablePolicy $DeliverablePolicy
    $normalizedEvidencePolicy = Get-NormalizedEvidencePolicy -EvidencePolicy $EvidencePolicy

    # Treat the root context object as immutable after creation.
    # Mutable runtime state belongs under Cache only; do not mirror cache
    # entries back onto the root context object.
    [pscustomobject]@{
        TenantId            = $TenantId
        TenantName          = $TenantName
        TenantPrimaryDomain = $TenantPrimaryDomain
        OutputPath          = $OutputPath
        RawOutputPath       = $RawOutputPath
        HtmlOutputPath      = $HtmlOutputPath
        RemediationMap      = $RemediationMap
        GraphContext        = $GraphContext
        ConnectedModules    = $normalizedConnectedModules
        ConnectionResults   = $normalizedConnectionResults
        ExecutionMode       = $ExecutionMode
        ScoringMode         = $ScoringMode
        DeliverablePolicy   = $normalizedDeliverablePolicy
        EvidencePolicy      = $normalizedEvidencePolicy
        RunStatus           = 'Initialized'
        DeliverableReady    = $true
        ScorePublishable    = $true
        LicenseInfo         = [pscustomobject]@{}
        FeatureFlags        = [ordered]@{}
        M365FeatureFlags    = [ordered]@{
            HasExchangeOnline         = [bool]($m365LicenseInfo.HasExchangeOnlinePlan1 -or $m365LicenseInfo.HasExchangeOnlinePlan2)
            HasExchangeOnlinePlan2    = [bool]$m365LicenseInfo.HasExchangeOnlinePlan2
            HasSharePointOnline       = [bool]($m365LicenseInfo.HasSharePointOnlinePlan1 -or $m365LicenseInfo.HasSharePointOnlinePlan2)
            HasTeams                  = [bool]$m365LicenseInfo.HasTeams
            HasDefenderForOffice365P1 = [bool]$m365LicenseInfo.HasDefenderForOffice365P1
            HasDefenderForOffice365P2 = [bool]$m365LicenseInfo.HasDefenderForOffice365P2
            HasDefenderForOffice365   = [bool]($m365LicenseInfo.HasDefenderForOffice365P1 -or $m365LicenseInfo.HasDefenderForOffice365P2)
            HasPurview                = [bool]$m365LicenseInfo.HasPurview
            HasComplianceE3OrHigher   = [bool]$m365LicenseInfo.HasComplianceE3OrHigher
        }
        Cache               = $cache
        CreatedAtUtc        = $createdAtUtc
    }
}

Export-ModuleMember -Function Get-AssessmentTenantMetadata, New-AssessmentContext, Get-M365LicenseProfile
