#requires -Version 7.4
param([Parameter(Mandatory)] [string] $Binary)
$ErrorActionPreference = 'Stop'
$original = $env:RSUDO_EXE
try {
    $env:RSUDO_EXE = (Get-Item -LiteralPath $Binary).FullName
    . "$PSScriptRoot/../integrations/shell.ps1"
    $state = rsudo status --json | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0 -or $state.shell -ne 'pwsh') { throw 'rsudo did not detect the calling shell.' }
    try {
        rsudo -n --uac { throw 'must not execute' }
        throw 'Conflicting prompt options were accepted.'
    } catch {
        if ($_.Exception.Message -notlike '*conflicts*') { throw }
    }
    'PowerShell shortcuts passed'
} finally {
    $env:RSUDO_EXE = $original
}
