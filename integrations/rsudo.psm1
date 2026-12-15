#requires -Version 7.4

function Invoke-Rsudo {
    [CmdletBinding()]
    param(
        [Parameter(Position = 0)] [object] $Command,
        [switch] $Uac,
        [switch] $Inline
    )

    if ($Command -is [scriptblock]) {
        $source = $Command.ToString()
    } elseif ($Command -is [string] -and $Command -ceq '!!') {
        $source = (Microsoft.PowerShell.Core\Get-History -Count 1).CommandLine
        if (!$source) { throw 'No previous command in this PowerShell session.' }
    } else {
        throw 'Invoke-Rsudo expects a script block or the literal !! for the previous command.'
    }

    $binary = $env:RSUDO_EXE ?? [IO.Path]::GetFullPath("$PSScriptRoot\..\rsudo.exe")
    if (![IO.Path]::IsPathFullyQualified($binary) -or ![IO.File]::Exists($binary)) {
        throw 'Install rsudo.exe next to the integrations directory or set RSUDO_EXE to its absolute path.'
    }

    $options = @(
        if ($Uac) { '--uac' }
        if ($Inline) { '--inline' }
    )
    # A separate UAC window needs readable text. Inline, use native CLIXML.
    # Legacy console code pages lose Unicode even inside XML. In that case
    # carry each serialized object as ASCII without changing console settings.
    $format = if ($Uac -and !$Inline) { 'Text' } else { 'XML' }
    $armor = $format -eq 'XML' -and [Console]::OutputEncoding.CodePage -ne 65001
    if ($armor) {
        $serialize = {
            $xml = [System.Management.Automation.PSSerializer]::Serialize($_)
            [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($xml))
        }
        $source = "& {`n$source`nif (!`$?) { exit 1 }`n} | ForEach-Object { $serialize }"
    }
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($source))
    & $binary @options '--' "$PSHOME\pwsh.exe" -NoLogo -NoProfile -NonInteractive `
        -OutputFormat $format -EncodedCommand $encoded | ForEach-Object {
            if ($armor) {
                $xml = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($_))
                $PSCmdlet.WriteObject([System.Management.Automation.PSSerializer]::Deserialize($xml))
            } else {
                $PSCmdlet.WriteObject($_)
            }
        }
}

Export-ModuleMember -Function Invoke-Rsudo
