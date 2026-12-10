# Disposable hosted Windows runner only.
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:RUNNER_OS -ne 'Windows') {
    throw 'Hosted Windows runner required'
}
$path = Join-Path $PSScriptRoot '../edge/collect-host-observation.ps1'
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
if ($errors.Count -ne 0) { throw 'Collector parse error' }
$fn = @($ast.FindAll({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Observe'}, $true))
if ($fn.Count -ne 1) { throw 'Unexpected observation helper' }
. ([scriptblock]::Create($fn[0].Extent.Text))
$good = Observe { ConvertTo-Json -InputObject @([pscustomobject]@{fixture=42}) -Compress }
if ($good.status -ne 'observed' -or $good.value[0].fixture -ne 42) { throw 'Positive fixture failed' }
$bad = Observe { throw 'synthetic permission denied' }
if ($bad.status -ne 'unknown' -or $null -ne $bad.value) { throw 'Error classification failed' }
$empty = Observe { }
if ($empty.status -ne 'unknown') { throw 'Empty classification failed' }
$large = Observe { ConvertTo-Json -InputObject @(1..65) -Compress }
if ($large.status -ne 'unknown') { throw 'Bounded inventory classification failed' }
$ambiguous = Observe { '{"value":1,"Value":2}' }
if ($ambiguous.status -ne 'unknown') { throw 'Ambiguous JSON classification failed' }
$raw = & $path -ClaimedCommit ('a'*40) -Scope 'synthetic-windows-ci' -VMName 'qc-ci-nonexistent-vm'
$obj = ($raw -join [Environment]::NewLine) | ConvertFrom-Json
if ($obj.schema -ne 'qc-host-observation-v1' -or $obj.platform -ne 'windows-hyperv' -or
    $obj.independently_verified -ne $false -or $obj.production_authorized -ne $false -or
    $obj.scope -ne 'synthetic-windows-ci') { throw 'Collector output contract failed' }
foreach ($name in @('protected_storage','paging','hibernation','crash_dump','hyperv_vm','checkpoint_inventory')) {
    $entry = $obj.observations.$name
    if ($null -eq $entry -or $entry.status -notin @('observed','unknown')) { throw 'Invalid observation' }
    if ($entry.status -eq 'unknown' -and $null -ne $entry.value) { throw 'Unknown leaked value' }
}
if ($obj.observations.hyperv_vm.status -ne 'unknown' -or $obj.observations.checkpoint_inventory.status -ne 'unknown') {
    throw 'Unexpected real VM observation'
}
Write-Output 'QC_WINDOWS_DISPOSABLE_COLLECTOR_CONTRACT=PASS'
