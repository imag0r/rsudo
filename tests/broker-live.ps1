#requires -Version 7.4
[CmdletBinding()]
param([Parameter(Mandatory)] [string] $Binary)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$rsudo = (Get-Item -LiteralPath $Binary).FullName
$state = & $rsudo status --json | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or $state.elevated) {
    throw 'Run this test from an unelevated interactive PowerShell session.'
}
if ([Console]::IsInputRedirected -or !(Get-Service -Name rsudo -ErrorAction SilentlyContinue | Where-Object Status -eq Running)) {
    throw 'The installed rsudo service and an interactive console are required.'
}

# Verify -n fails without exiting a child or invoking another elevation path.
$result = & $rsudo -n -- $rsudo status --json 2>$null
if ($LASTEXITCODE -ne 1 -or $result) { throw 'An unauthenticated child ran or the prompt did not fail closed.' }

'Enter your Windows account password at the rsudo prompt. Do not run this script with transcript capture.'
$probe = @'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
[pscustomobject]@{
    Sid = $identity.User.Value
    Elevated = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    Value = [Console]::ReadLine()
    Directory = (Get-Location).Path
} | ConvertTo-Json -Compress
[Console]::Error.WriteLine('rsudo-smoke-stderr')
exit 37
'@
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($probe))
$stderr = [IO.Path]::GetTempFileName()
try {
    $inputValue = 'unchanged-input'
    $parent = [Security.Principal.WindowsIdentity]::GetCurrent()
    try { $sid = $parent.User.Value } finally { $parent.Dispose() }
    $cwd = (Get-Location).Path
    $out = $inputValue | & $rsudo -- "$PSHOME/pwsh.exe" -NoProfile -NonInteractive -EncodedCommand $encoded 2>$stderr
    if ($LASTEXITCODE -ne 37) {
        $diagnostic = Get-Content -LiteralPath $stderr -Raw
        throw "Broker did not propagate exit code 37 (exit $LASTEXITCODE): $diagnostic"
    }
    $child = $out | ConvertFrom-Json
    if (!$child.Elevated -or $child.Sid -ne $sid -or $child.Value -cne $inputValue -or $child.Directory -ne $cwd) {
        throw 'Child identity, elevation, cwd, or stdin differs from the requested execution.'
    }
    if ((Get-Content -LiteralPath $stderr -Raw).Trim() -ne 'rsudo-smoke-stderr') {
        throw 'Child stderr was not forwarded separately.'
    }
    'Live broker test passed: same user, elevated token, cwd, stdin/stdout/stderr, exit 37.'
} finally {
    Remove-Item -LiteralPath $stderr -ErrorAction SilentlyContinue
}
