#requires -Version 7.4
# Dot-source this file to opt into session-local rsudo syntax. Use rsudo.exe
# directly when exact native shell parsing (including a literal --) matters.
Import-Module "$PSScriptRoot\rsudo.psm1" -ErrorAction Stop

function rsudo {
    $tokens = $args
    $index = 0
    $nonInteractive = $false
    $uac = $false
    $inline = $false
    while ($index -lt $tokens.Count) {
        if ($tokens[$index] -cin '-n', '--non-interactive') { $nonInteractive = $true }
        elseif ($tokens[$index] -ceq '--uac') { $uac = $true }
        elseif ($tokens[$index] -ceq '--inline') { $inline = $true }
        else { break }
        $index++
    }
    if ($uac -and $nonInteractive) { throw '--uac conflicts with -n.' }
    $remaining = $tokens.Count - $index
    $action = $tokens[$index]
    if ($remaining -eq 1 -and ($action -is [scriptblock] -or $action -ceq '!!')) {
        Invoke-Rsudo -Command $action -Uac:$uac -Inline:$inline
        return
    }
    $binary = $env:RSUDO_EXE ?? [IO.Path]::GetFullPath("$PSScriptRoot\..\rsudo.exe")
    if (![IO.Path]::IsPathFullyQualified($binary) -or ![IO.File]::Exists($binary)) {
        throw 'Install rsudo.exe next to the integrations directory or set RSUDO_EXE to its absolute path.'
    }
    & $binary @tokens
}
