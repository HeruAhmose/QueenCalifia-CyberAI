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
        $value = @(Receive-Job -Job $job -ErrorAction Stop)
        if ($value.Count -eq 0 -or $value.Count -gt 64) { return @{status='unknown'; value=$null} }
        $encoded = ConvertTo-Json -InputObject $value -Depth 5 -Compress
        if ($encoded.Length -gt 32768) { return @{status='unknown'; value=$null} }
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
    Get-BitLockerVolume | Select-Object VolumeType, ProtectionStatus, VolumeStatus, EncryptionPercentage
}
$observations.paging = Observe {
    $ErrorActionPreference = 'Stop'
    $cs = Get-CimInstance Win32_ComputerSystem -OperationTimeoutSec 10
    $pages = @(Get-CimInstance Win32_PageFileUsage -OperationTimeoutSec 10)
    [pscustomobject]@{automatic=$cs.AutomaticManagedPagefile; count=$pages.Count}
}
$observations.hibernation = Observe {
    $ErrorActionPreference = 'Stop'
    Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Power' |
        Select-Object HibernateEnabled, HiberFileSizePercent
}
$observations.crash_dump = Observe {
    $ErrorActionPreference = 'Stop'
    Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl' |
        Select-Object CrashDumpEnabled, AutoReboot, AlwaysKeepMemoryDump
}
$observations.hyperv_vm = Observe {
    param($Name)
    $ErrorActionPreference = 'Stop'
    $vm = @(Get-VM -Name $Name | Where-Object Name -CEQ $Name)
    if ($vm.Count -ne 1) { throw 'VM identity not established' }
    $vm | Select-Object State, CheckpointType, AutomaticCheckpointsEnabled,
        DynamicMemoryEnabled, AutomaticStopAction
} @($VMName)
$observations.checkpoint_inventory = Observe {
    param($Name)
    $ErrorActionPreference = 'Stop'
    $vm = @(Get-VM -Name $Name | Where-Object Name -CEQ $Name)
    if ($vm.Count -ne 1) { throw 'VM identity not established' }
    $snapshots = @(Get-VMSnapshot -VM $vm[0])
    [pscustomobject]@{count=$snapshots.Count; types=@($snapshots | Select-Object -ExpandProperty SnapshotType -Unique)}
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
