# R14.4 read-only Windows / Hyper-V candidate observation.
# Never imports credentials, mounts media, creates checkpoints or changes settings.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{40}$')][string]$ClaimedCommit,
    [Parameter(Mandatory)][ValidatePattern('^[a-z0-9][a-z0-9-]{0,63}$')][string]$Scope,
    [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9][A-Za-z0-9_. -]{0,79}$')][string]$VMName
)
$ErrorActionPreference = 'Stop'
function Observe([scriptblock]$Query, [object[]]$Arguments = @()) {
    $job = $null
    try {
        $job = Start-Job -ScriptBlock $Query -ArgumentList $Arguments
        if (-not (Wait-Job -Job $job -Timeout 20)) {
            return @{status='unknown'; value=$null}
        }
        if ($job.State -ne 'Completed') { return @{status='unknown'; value=$null} }
        # Serialize inside the worker before PowerShell remoting decorates
        # CIM/enum objects. Receive only one bounded JSON string.
        $messages = @(Receive-Job -Job $job -ErrorAction Stop)
        if ($messages.Count -ne 1 -or $messages[0] -isnot [string] -or
            $messages[0].Length -gt 32768) { return @{status='unknown'; value=$null} }
        $value = @(ConvertFrom-Json -InputObject ([string]$messages[0]) -ErrorAction Stop)
        if ($value.Count -eq 0 -or $value.Count -gt 64) { return @{status='unknown'; value=$null} }
        return @{status='observed'; value=$value}
    } catch {
        return @{status='unknown'; value=$null}
    } finally {
        if ($null -ne $job) { Remove-Job -Job $job -Force -ErrorAction SilentlyContinue }
    }
}
$observations = [ordered]@{}
$observations.protected_storage = Observe {
    $ErrorActionPreference = 'Stop'
    $rows = @(Get-BitLockerVolume | ForEach-Object {
        [pscustomobject]@{volume_type=[string]$_.VolumeType; protection_status=[string]$_.ProtectionStatus;
            volume_status=[string]$_.VolumeStatus; encryption_percentage=$_.EncryptionPercentage}
    })
    ConvertTo-Json -InputObject $rows -Depth 4 -Compress
}
$observations.paging = Observe {
    $ErrorActionPreference = 'Stop'
    $cs = Get-CimInstance Win32_ComputerSystem -OperationTimeoutSec 10
    $pages = @(Get-CimInstance Win32_PageFileUsage -OperationTimeoutSec 10)
    ConvertTo-Json -InputObject @([pscustomobject]@{automatic=$cs.AutomaticManagedPagefile; count=$pages.Count}) -Compress
}
$observations.hibernation = Observe {
    $ErrorActionPreference = 'Stop'
    $item = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Power'
    ConvertTo-Json -InputObject @([pscustomobject]@{hibernate_enabled=$item.HibernateEnabled;
        hiberfile_size_percent=$item.HiberFileSizePercent}) -Compress
}
$observations.crash_dump = Observe {
    $ErrorActionPreference = 'Stop'
    $item = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl'
    ConvertTo-Json -InputObject @([pscustomobject]@{crash_dump_enabled=$item.CrashDumpEnabled;
        auto_reboot=$item.AutoReboot; always_keep_memory_dump=$item.AlwaysKeepMemoryDump}) -Compress
}
$observations.hyperv_vm = Observe {
    param($Name)
    $ErrorActionPreference = 'Stop'
    $vm = @(Get-VM -Name $Name | Where-Object Name -CEQ $Name)
    if ($vm.Count -ne 1) { throw 'VM identity not established' }
    $item = $vm[0]
    ConvertTo-Json -InputObject @([pscustomobject]@{state=[string]$item.State;
        checkpoint_type=[string]$item.CheckpointType; automatic_checkpoints_enabled=$item.AutomaticCheckpointsEnabled;
        dynamic_memory_enabled=$item.DynamicMemoryEnabled; automatic_stop_action=[string]$item.AutomaticStopAction}) -Compress
} @($VMName)
$observations.checkpoint_inventory = Observe {
    param($Name)
    $ErrorActionPreference = 'Stop'
    $vm = @(Get-VM -Name $Name | Where-Object Name -CEQ $Name)
    if ($vm.Count -ne 1) { throw 'VM identity not established' }
    $snapshots = @(Get-VMSnapshot -VM $vm[0])
    $types = @($snapshots | ForEach-Object { [string]$_.SnapshotType } | Select-Object -Unique)
    ConvertTo-Json -InputObject @([pscustomobject]@{count=$snapshots.Count; types=$types}) -Compress
} @($VMName)
[ordered]@{
    schema='qc-host-observation-v1'; platform='windows-hyperv'
    scope=$Scope; claimed_commit=$ClaimedCommit
    observed_utc=[DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
    origin='collector-reported'; independently_verified=$false; production_authorized=$false
    observations=$observations
    not_established=@('paging_volume_protection_correlation','historical_memory_persistence',
        'physical_memory_confidentiality','independent_custody','source_commit_provenance')
} | ConvertTo-Json -Depth 8
