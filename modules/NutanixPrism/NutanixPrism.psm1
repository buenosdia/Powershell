#requires -Version 7.0

function New-NtxSession {
    <#
    .SYNOPSIS
    Creates a Prism Central v4 connection object for the Get-Ntx and Resize-Ntx commands.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Only builds an in-memory connection object; nothing on Prism changes.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string]$PrismCentral,
        [pscredential]$Credential,
        [ValidateRange(1, 65535)] [int]$Port = 9440,
        [ValidatePattern('^v4\.\d+$')] [string]$VmmApiVersion = 'v4.0',
        [ValidatePattern('^v4\.\d+$')] [string]$PrismApiVersion = 'v4.0',
        [ValidatePattern('^v4\.\d+$')] [string]$NetworkApiVersion = 'v4.0',
        [ValidatePattern('^v4\.\d+$')] [string]$ClusterApiVersion = 'v4.0',
        [switch]$SkipCertificateCheck
    )
    $Server = $PrismCentral.Trim().Trim('[', ']')
    if ([uri]::CheckHostName($Server) -eq [System.UriHostNameType]::Unknown) {
        throw 'Supply a Prism Central hostname or IP address.'
    }
    if (-not $Credential) { $Credential = Get-Credential -Message 'Prism Central credentials' }
    if (-not $Credential) { throw 'No Prism Central credentials supplied.' }
    $Uri = [UriBuilder]::new('https', $Server, $Port, '/api')
    [pscustomobject]@{
        PSTypeName = 'Nutanix.PrismSession'
        ApiRoot = $Uri.Uri.AbsoluteUri.TrimEnd('/')
        Credential = $Credential
        VmmApiVersion = $VmmApiVersion
        PrismApiVersion = $PrismApiVersion
        NetworkApiVersion = $NetworkApiVersion
        ClusterApiVersion = $ClusterApiVersion
        SkipCertificateCheck = [bool]$SkipCertificateCheck
    }
}

function Invoke-NtxRequest {
    param($Session, [string]$Path, [string]$Method = 'GET', $Body, [string]$ETag)
    $User = $Session.Credential.UserName.TrimStart('\')
    $Pair = '{0}:{1}' -f $User, $Session.Credential.GetNetworkCredential().Password
    $Authorization = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Pair))
    $Headers = @{ Authorization = "Basic $Authorization"; Accept = 'application/json' }
    if ($Method -ne 'GET') {
        $RequestId = [guid]::NewGuid().ToString()
        $Headers['NTNX-Request-Id'] = $RequestId
        if (-not $ETag) { throw "No ETag available for $Method $Path." }
        $Headers['If-Match'] = $ETag
    }
    $Request = @{
        Uri = "$($Session.ApiRoot)/$Path"; Method = $Method; Headers = $Headers
        TimeoutSec = 60; MaximumRedirection = 0; ErrorAction = 'Stop'
        SkipCertificateCheck = $Session.SkipCertificateCheck
    }
    if ($ETag) { $Request.SkipHeaderValidation = $true }
    if ($null -ne $Body) {
        $Request.ContentType = 'application/json'
        $Request.Body = ConvertTo-Json -InputObject $Body -Depth 99 -Compress -WarningAction Stop
    }
    try {
        $Response = Invoke-WebRequest @Request
    }
    catch {
        $Detail = if ($_.ErrorDetails.Message) { $_.ErrorDetails.Message } else { $_.Exception.Message }
        $Status = if ($_.Exception.Response) { [int]$_.Exception.Response.StatusCode }
        $RequestInfo = if ($RequestId) { " Request ID $RequestId." }
        throw "Prism $Method $Path failed (HTTP $Status).$RequestInfo $Detail"
    }
    $Json = if ($Response.Content) { ConvertFrom-Json -InputObject $Response.Content -Depth 100 -ErrorAction Stop }
    [pscustomobject]@{ Json = $Json; ETag = @($Response.Headers['ETag'])[0] }
}

function Get-NtxCollection {
    param($Session, [string]$Path, [string]$Filter)
    $Seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $Page = 0
    $Count = 0
    do {
        $Query = '$page={0}&$limit=100' -f $Page
        if ($Filter) { $Query += '&$filter=' + [uri]::EscapeDataString($Filter) }
        $Response = (Invoke-NtxRequest $Session "${Path}?$Query").Json
        $Items = @($Response.data | Where-Object { $null -ne $_ })
        foreach ($Item in $Items) {
            if ($Item.extId -and -not $Seen.Add([string]$Item.extId)) {
                throw "Inventory returned duplicate ID '$($Item.extId)' from $Path. Retry the inventory read."
            }
            $Item
        }
        $Count += $Items.Count
        $Page++
        $Total = $Response.metadata.totalAvailableResults
        if (-not $Items.Count -and $null -ne $Total -and $Count -lt $Total) {
            throw "Inventory ended before all results were returned from $Path."
        }
    } while ($Items.Count -and (($null -ne $Total -and $Count -lt $Total) -or ($null -eq $Total -and $Items.Count -eq 100)))
}

function Get-NtxVm {
    <#
    .SYNOPSIS
    Returns every AHV VM (optionally filtered), or one VM when -VmExtId is given.
    #>
    [CmdletBinding(DefaultParameterSetName = 'List')]
    param(
        [Parameter(Mandatory, Position = 0)] $Session,
        [Parameter(Mandatory, ParameterSetName = 'ById', Position = 1)] [guid]$VmExtId,
        [Parameter(ParameterSetName = 'ById')] [switch]$WithETag,
        [Parameter(ParameterSetName = 'List')] [string]$Filter
    )
    if ($PSCmdlet.ParameterSetName -eq 'List') {
        return Get-NtxCollection $Session "vmm/$($Session.VmmApiVersion)/ahv/config/vms" $Filter
    }
    $Response = Invoke-NtxRequest $Session "vmm/$($Session.VmmApiVersion)/ahv/config/vms/$VmExtId"
    if (-not $Response.Json.data -or $Response.Json.data.extId -ne $VmExtId.ToString()) {
        throw "Prism returned no matching VM object for $VmExtId."
    }
    if ($WithETag) {
        $Etag = $Response.ETag
        if (-not $Etag) { $Etag = $Response.Json.data.'$reserved'.ETag }
        return [pscustomobject]@{ Data = $Response.Json.data; ETag = $Etag }
    }
    $Response.Json.data
}

function Get-NtxSubnet {
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session, [string]$Filter)
    Get-NtxCollection $Session "networking/$($Session.NetworkApiVersion)/config/subnets" $Filter
}

function Get-NtxCluster {
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session, [string]$Filter)
    Get-NtxCollection $Session "clustermgmt/$($Session.ClusterApiVersion)/config/clusters" $Filter
}

function Get-NtxHost {
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session, [guid]$ClusterExtId, [string]$Filter)
    $Path = "clustermgmt/$($Session.ClusterApiVersion)/config/hosts"
    if ($PSBoundParameters.ContainsKey('ClusterExtId')) {
        $Path = "clustermgmt/$($Session.ClusterApiVersion)/config/clusters/$ClusterExtId/hosts"
    }
    Get-NtxCollection $Session $Path $Filter
}

function Get-NtxTemplate {
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session, [string]$Filter)
    Get-NtxCollection $Session "vmm/$($Session.VmmApiVersion)/content/templates" $Filter
}

function Get-NtxImage {
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session, [string]$Filter)
    Get-NtxCollection $Session "vmm/$($Session.VmmApiVersion)/content/images" $Filter
}

function Get-NtxTask {
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session, [Parameter(Mandatory)] [string]$TaskExtId)
    $Id = [uri]::EscapeDataString($TaskExtId)
    (Invoke-NtxRequest $Session "prism/$($Session.PrismApiVersion)/config/tasks/$Id").Json.data
}

function Wait-NtxTask {
    param($Session, [string]$TaskExtId, [int]$TimeoutSeconds)
    if (-not $TaskExtId) { throw 'Prism returned no task ID. Check Prism Tasks before retrying.' }
    Write-Verbose "$(Get-Date) [$env:COMPUTERNAME] Waiting for Prism task $TaskExtId."
    $Deadline = [Diagnostics.Stopwatch]::StartNew()
    do {
        $Task = Get-NtxTask $Session $TaskExtId
        if ($Task.status -eq 'SUCCEEDED') { return }
        if ($Task.status -in 'FAILED', 'ABORTED', 'CANCELED', 'CANCELLED') {
            $Messages = @($Task.errorMessages.message) + @($Task.legacyErrorMessage)
            $Detail = ($Messages | Where-Object { $_ }) -join ' | '
            throw "Prism task $TaskExtId ended as $($Task.status). $Detail"
        }
        if ($Deadline.Elapsed.TotalSeconds -lt $TimeoutSeconds) { Start-Sleep -Seconds 2 }
    } while ($Deadline.Elapsed.TotalSeconds -lt $TimeoutSeconds)
    throw "Prism task $TaskExtId timed out (last status: $($Task.status)). Check the task before retrying."
}

function Wait-NtxVmDetail {
    param($Session, [guid]$VmExtId, [scriptblock]$Condition, [int]$TimeoutSeconds, [string]$Expected)
    $Deadline = [Diagnostics.Stopwatch]::StartNew()
    do {
        $Read = Get-NtxVm $Session $VmExtId -WithETag
        if (& $Condition $Read.Data) { return $Read }
        if ($Deadline.Elapsed.TotalSeconds -lt $TimeoutSeconds) { Start-Sleep -Seconds 2 }
    } while ($Deadline.Elapsed.TotalSeconds -lt $TimeoutSeconds)
    $Vm = $Read.Data
    throw ("Timed out verifying {0}. Last Prism state: {1}, {2} socket(s) x {3} core(s) x {4} thread(s), {5} RAM bytes." -f
        $Expected, $Vm.powerState, $Vm.numSockets, $Vm.numCoresPerSocket, $Vm.numThreadsPerCore, $Vm.memorySizeBytes)
}

function Invoke-NtxVmAction {
    param($Session, [string]$VmPath, [ValidateSet('shutdown', 'power-on')] [string]$Action,
        [string]$ETag, [int]$TimeoutSeconds)
    $Response = Invoke-NtxRequest $Session "$VmPath/`$actions/$Action" -Method POST -ETag $ETag
    Wait-NtxTask $Session $Response.Json.data.extId $TimeoutSeconds
}

function Test-NtxHardware {
    param($Vm, $Target)
    $Vm.numSockets -eq $Target.numSockets -and $Vm.numCoresPerSocket -eq $Target.numCoresPerSocket -and $Vm.numThreadsPerCore -eq $Target.numThreadsPerCore -and $Vm.memorySizeBytes -eq $Target.memorySizeBytes
}

function Get-NtxResizeDecision {
    param($Vm, $Target, [switch]$OfflineOnly)
    if ($Vm.powerState -notin 'ON', 'OFF') {
        throw "VM '$($Vm.name)' returned power state '$($Vm.powerState)'. Wait for it to reach ON or OFF."
    }
    foreach ($Field in $Target.Keys) {
        if ($Vm.$Field -le 0 -or $null -eq $Vm.$Field) {
            throw "VM '$($Vm.name)' returned no valid $Field. Hardware cannot be verified."
        }
    }
    if (Test-NtxHardware $Vm $Target) {
        return @{ Mode = 'NoChange'; Reason = 'Hardware already matches' }
    }
    if ($Vm.powerState -eq 'OFF') {
        return @{ Mode = 'Offline'; Reason = 'VM is already off' }
    }
    if ($OfflineOnly) {
        return @{ Mode = 'ShutdownResizeRestart'; Reason = 'Offline sizing was requested' }
    }
    if ($Vm.numCoresPerSocket -ne $Target.numCoresPerSocket -or $Vm.numThreadsPerCore -ne $Target.numThreadsPerCore) {
        return @{ Mode = 'ShutdownResizeRestart'; Reason = 'CPU cores per socket or threads per core change' }
    }
    if ($Target.numSockets -lt $Vm.numSockets -or $Target.memorySizeBytes -lt $Vm.memorySizeBytes) {
        return @{ Mode = 'ShutdownResizeRestart'; Reason = 'CPU sockets or RAM decrease' }
    }
    if ($Target.numSockets -gt $Vm.numSockets -and $null -ne $Vm.isCpuHotplugEnabled -and -not $Vm.isCpuHotplugEnabled) {
        return @{ Mode = 'ShutdownResizeRestart'; Reason = 'CPU hot-add is disabled' }
    }
    if ($Target.memorySizeBytes -gt $Vm.memorySizeBytes -and @($Vm.gpus | Where-Object { $_ }).Count) {
        return @{ Mode = 'ShutdownResizeRestart'; Reason = 'VM has a GPU configured and RAM is increasing' }
    }
    @{ Mode = 'Live'; Reason = 'Attempt an increase while the VM is running' }
}

function Resize-NtxVmHardware {
    <#
    .SYNOPSIS
    Resizes a single AHV VM and restores its original power state on success.
    .DESCRIPTION
    PlanOnly and WhatIf are read-only. OfflineOnly requests offline sizing for
    VMs with a pending change. An unsuccessful live resize stops without
    escalating to guest shutdown. An unsuccessful offline resize or sizing
    verification stops before power-on. The returned sizing is from Prism,
    so Live does not assert that the OS has brought new resources online.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)] $Session,
        [Parameter(Mandatory)] [guid]$VmExtId,
        [Parameter(Mandatory)] [ValidateRange(1, 2147483647)] [int]$CpuSockets,
        [Parameter(Mandatory)] [ValidateRange(1, 2147483647)] [int]$CoresPerSocket,
        [Parameter(Mandatory)] [ValidateRange(1, 2147483647)] [int]$MemoryGiB,
        [ValidateRange(1, 2147483647)] [int]$ThreadsPerCore = 1,
        [guid]$ExpectedClusterExtId,
        [string]$ExpectedName,
        [ValidateRange(5, 86400)] [int]$TimeoutSeconds = 900,
        [switch]$OfflineOnly,
        [switch]$PlanOnly
    )

    $Target = [ordered]@{
        numSockets = $CpuSockets; numCoresPerSocket = $CoresPerSocket
        numThreadsPerCore = $ThreadsPerCore; memorySizeBytes = [long]$MemoryGiB * 1GB
    }
    $HasExpectedCluster = $PSBoundParameters.ContainsKey('ExpectedClusterExtId')
    $Snapshot = Get-NtxVm $Session $VmExtId -WithETag
    $Initial = $Snapshot.Data
    if (($ExpectedName -and $Initial.name -ne $ExpectedName) -or
        ($HasExpectedCluster -and $Initial.cluster.extId -ne $ExpectedClusterExtId.ToString())) {
        throw "VM $VmExtId no longer matches the expected name or cluster."
    }
    $Decision = Get-NtxResizeDecision $Initial $Target -OfflineOnly:$OfflineOnly
    if ($Decision.Mode -ne 'NoChange' -and -not $Snapshot.ETag) {
        throw "Prism supplied no ETag for '$($Initial.name)'."
    }
    $Result = [pscustomobject]@{
        Date = "$(Get-Date)"; ComputerName = $env:COMPUTERNAME
        Name = $Initial.name; VmExtId = $VmExtId; ClusterExtId = $Initial.cluster.extId
        Mode = $Decision.Mode; Reason = $Decision.Reason; Status = 'Planned'
        InitialPowerState = $Initial.powerState; FinalPowerState = $null; Restarted = $false
        OldCpuSockets = $Initial.numSockets; OldCoresPerSocket = $Initial.numCoresPerSocket
        OldThreadsPerCore = $Initial.numThreadsPerCore; OldMemoryGiB = $Initial.memorySizeBytes / 1GB
        CpuSockets = $CpuSockets; CoresPerSocket = $CoresPerSocket
        ThreadsPerCore = $ThreadsPerCore; MemoryGiB = $MemoryGiB
    }
    if ($PlanOnly) { return $Result }
    if ($Decision.Mode -eq 'NoChange') {
        $Result.Status = 'Unchanged'
        $Result.FinalPowerState = $Initial.powerState
        return $Result
    }

    $Label = "$($Initial.name) ($VmExtId)"
    $Description = "{0}: {1} socket(s) x {2} core(s) x {3} thread(s), {4} GiB. {5}" -f $Decision.Mode, $CpuSockets, $CoresPerSocket, $ThreadsPerCore, $MemoryGiB, $Decision.Reason
    if (-not $PSCmdlet.ShouldProcess($Label, $Description)) { return $Result }

    $VmPath = "vmm/$($Session.VmmApiVersion)/ahv/config/vms/$VmExtId"
    $Phase = 'pre-update check'
    try {
        $Current = Get-NtxVm $Session $VmExtId -WithETag
        $Vm = $Current.Data
        $CurrentDecision = Get-NtxResizeDecision $Vm $Target -OfflineOnly:$OfflineOnly
        if ($Vm.name -ne $Initial.name -or $Vm.cluster.extId -ne $Initial.cluster.extId -or
            $Vm.powerState -ne $Initial.powerState -or $CurrentDecision.Mode -ne $Decision.Mode -or
            $Current.ETag -ne $Snapshot.ETag) {
            throw 'VM configuration or power state changed during planning. Recheck the plan.'
        }

        if ($Decision.Mode -eq 'ShutdownResizeRestart') {
            $Phase = 'graceful ACPI shutdown'
            Write-Verbose "$(Get-Date) [$env:COMPUTERNAME] Requesting guest shutdown for $Label."
            Invoke-NtxVmAction $Session $VmPath shutdown $Current.ETag $TimeoutSeconds
            $Current = Wait-NtxVmDetail $Session $VmExtId { param($Vm) $Vm.powerState -eq 'OFF' } $TimeoutSeconds 'power state OFF'
            if ($Current.Data.name -ne $Initial.name -or $Current.Data.cluster.extId -ne $Initial.cluster.extId) {
                throw 'VM name or cluster changed during shutdown.'
            }
        }

        $Phase = 'hardware update'
        # PUT expects a full VM spec. Use the fresh GET entity and change only the sizing fields.
        $Spec = $Current.Data
        foreach ($Field in $Target.Keys) {
            $Spec | Add-Member -NotePropertyName $Field -NotePropertyValue $Target[$Field] -Force
        }
        Write-Verbose "$(Get-Date) [$env:COMPUTERNAME] Submitting hardware update for $Label."
        $Update = Invoke-NtxRequest $Session $VmPath -Method PUT -Body $Spec -ETag $Current.ETag
        Wait-NtxTask $Session $Update.Json.data.extId $TimeoutSeconds

        $Phase = 'hardware verification'
        $ExpectedState = if ($Decision.Mode -eq 'Live') { 'ON' } else { 'OFF' }
        $Verified = Wait-NtxVmDetail $Session $VmExtId {
            param($Vm)
            $Vm.name -eq $Initial.name -and $Vm.cluster.extId -eq $Initial.cluster.extId -and $Vm.powerState -eq $ExpectedState -and (Test-NtxHardware $Vm $Target)
        } $TimeoutSeconds "requested sizing and power state $ExpectedState"

        if ($Decision.Mode -eq 'ShutdownResizeRestart') {
            $Phase = 'power-on'
            Write-Verbose "$(Get-Date) [$env:COMPUTERNAME] Powering on $Label after sizing verification."
            Invoke-NtxVmAction $Session $VmPath 'power-on' $Verified.ETag $TimeoutSeconds
            $Phase = 'verification after power-on'
            $Verified = Wait-NtxVmDetail $Session $VmExtId {
                param($Vm)
                $Vm.name -eq $Initial.name -and $Vm.cluster.extId -eq $Initial.cluster.extId -and $Vm.powerState -eq 'ON' -and (Test-NtxHardware $Vm $Target)
            } $TimeoutSeconds 'requested sizing and power state ON'
            $Result.Restarted = $true
        }
        $Result.Status = 'Verified'
        $Result.FinalPowerState = $Verified.Data.powerState
        $Result
    }
    catch {
        throw "Resize of $Label stopped during ${Phase}. $($_.Exception.Message)"
    }
}

Export-ModuleMember -Function New-NtxSession, Get-NtxVm, Get-NtxSubnet, Get-NtxCluster, Get-NtxHost, Get-NtxTemplate, Get-NtxImage, Get-NtxTask, Resize-NtxVmHardware
