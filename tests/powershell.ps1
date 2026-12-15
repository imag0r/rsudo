#requires -Version 7.4
param([Parameter(Mandatory)] [string] $Binary)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

function Expect-Failure([scriptblock] $Action, [string] $Message) {
    try { & $Action } catch {
        if ($_.Exception.Message -like "*$Message*") { return }
        throw
    }
    throw "Expected failure containing: $Message"
}

if (Get-Module rsudo) { throw 'Run tests in a fresh pwsh -NoProfile process.' }
$originalBinary = $env:RSUDO_EXE
$modulePath = "$PSScriptRoot\..\integrations\rsudo.psm1"
$local = [powershell]::Create()
try {
    $env:RSUDO_EXE = (Get-Item -LiteralPath $Binary).FullName
    $status = & $env:RSUDO_EXE status --json | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0 -or $status.elevated -isnot [bool]) { throw 'Cannot determine current token.' }
    $module = Import-Module $modulePath -PassThru

    Expect-Failure { Invoke-Rsudo 'Write-Output unsafe' } 'script block'

    $objects = Invoke-Rsudo {
        [pscustomobject]@{ Label = 'two words: "雪"'; Number = 42 }
        exit 37
    } 2>&1
    $code = $LASTEXITCODE
    if ($status.elevated) {
        if ($code -ne 37 -or $objects.Label -cne 'two words: "雪"' -or $objects.Number -isnot [int] -or
            $objects.Number -ne 42) { throw 'Lost the PowerShell object or exit code.' }
    } elseif (!$code -or $objects.Label) { throw 'Local script block ran without authorization.' }

    # Never replay or modify the caller's actual history.
    $null = $local.AddCommand('Import-Module').AddArgument($modulePath).Invoke()
    $local.Commands.Clear()
    $settings = [System.Management.Automation.PSInvocationSettings]::new()
    $settings.AddToHistory = $true
    $null = $local.AddScript('Write-Output "previous command"').Invoke($null, $settings)
    $local.Commands.Clear()
    $history = $local.AddScript('Invoke-Rsudo !! 2>&1; $LASTEXITCODE').Invoke()
    if ($local.Streams.Error.Count) { throw $local.Streams.Error[0] }
    if ($status.elevated) {
        if ($history[0] -cne 'previous command' -or $history[-1] -ne 0) { throw 'History replay failed.' }
    } elseif (!$history[-1] -or $history -contains 'previous command') { throw 'History bypassed authorization.' }
} finally {
    $local.Dispose()
    if ($module) { Remove-Module $module }
    $env:RSUDO_EXE = $originalBinary
}
