#requires -Version 7.0
$ErrorActionPreference = 'Stop'
$launcher = Join-Path $PSScriptRoot '../edge/windows/qc.ps1'
$script:probeCount = 0
$script:sshCount = 0
function Get-VM {
    [CmdletBinding()] param([string]$Name)
    [pscustomobject]@{ State = 'Running' }
}
function Get-VMNetworkAdapter { throw 'Explicit address must bypass KVP' }
function Get-NetNeighbor { throw 'Explicit address must bypass neighbor discovery' }
function Test-NetConnection {
    [CmdletBinding()] param([string]$ComputerName, [int]$Port, [string]$InformationLevel)
    if ($ComputerName -ne '192.0.2.2' -or $Port -ne 22) { throw 'Unexpected endpoint' }
    $script:probeCount++
    return $true
}
function ssh.exe {
    if ('StrictHostKeyChecking=yes' -notin $args -or
        'StrictHostKeyChecking=accept-new' -in $args -or
        'BatchMode=yes' -notin $args -or
        'IdentitiesOnly=yes' -notin $args -or
        'qcadmin@192.0.2.2' -notin $args -or
        $args[-1] -ne 'STATUS') { throw 'Unexpected SSH security contract' }
    $script:sshCount++
    $global:LASTEXITCODE = 78
    'CONTROL_PLANE=systemd-hyperv-v1'
    'QUEEN_CALIFIA=BLOCKED'
}
$key = New-TemporaryFile
try {
    & $launcher -Action status -Hypervisor hyperv -HyperVGuestIPv4 192.0.2.2 -HyperVKeyPath $key.FullName
    if ($script:probeCount -ne 1 -or $script:sshCount -ne 1) { throw 'Explicit endpoint not exercised exactly once' }
    $rejected = $false
    try {
        & $launcher -Action status -Hypervisor hyperv -HyperVGuestIPv4 '127.0.0.1' -HyperVKeyPath $key.FullName
    } catch {
        if ($_.Exception.Message -notlike '*canonical unicast IPv4*') { throw }
        $rejected = $true
    }
    if (-not $rejected -or $script:sshCount -ne 1) { throw 'Invalid endpoint was not rejected' }
    'HYPERV_EXPLICIT_MANAGEMENT_ADDRESS=PASS'
} finally {
    Remove-Item -LiteralPath $key.FullName -Force
}
