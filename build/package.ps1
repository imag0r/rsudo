#requires -Version 7.4
[CmdletBinding()]
param([string] $Binary = "$PSScriptRoot/../target/release/rsudo.exe")
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$root = Split-Path $PSScriptRoot
$out = Join-Path $root 'target/package'
$binary = (Get-Item -LiteralPath $Binary).FullName
foreach ($folder in 'integrations', 'completions') {
    [void][IO.Directory]::CreateDirectory((Join-Path $out $folder))
}
Copy-Item -LiteralPath $binary -Destination "$out/rsudo.exe" -Force
foreach ($asset in 'rsudo.psm1', 'shell.ps1') {
    Copy-Item -LiteralPath "$root/integrations/$asset" -Destination "$out/integrations/" -Force
}
$files = @{ bash = 'rsudo.bash'; zsh = '_rsudo'; fish = 'rsudo.fish'; elvish = 'rsudo.elv'; powershell = 'rsudo.ps1' }
foreach ($shell in $files.Keys) {
    & $binary completions $shell > (Join-Path "$out/completions" $files[$shell])
}
$items = Get-ChildItem -LiteralPath $out -Recurse -File | Where-Object Name -ne 'SHA256SUMS'
$items | Sort-Object FullName | ForEach-Object {
    $relative = [IO.Path]::GetRelativePath($out, $_.FullName).Replace('\', '/')
    '{0}  {1}' -f (Get-FileHash -LiteralPath $_.FullName).Hash.ToLowerInvariant(), $relative
} | Set-Content -LiteralPath "$out/SHA256SUMS" -Encoding ascii
Write-Output $out
