[CmdletBinding()]
param(
    [string]$ProfilePath = $PROFILE.CurrentUserCurrentHost,
    [switch]$Uninstall
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$startMarker = "# >>> ClawDataAPIWeb URL auto-quote >>>"
$endMarker = "# <<< ClawDataAPIWeb URL auto-quote <<<"
$hook = @'
# >>> ClawDataAPIWeb URL auto-quote >>>
# Quote raw URLs before PowerShell can interpret '&' as the background operator.
& {
    if ($Host.Name -eq 'Windows PowerShell ISE Host') {
        return
    }

    Import-Module PSReadLine -ErrorAction SilentlyContinue
    if (-not (Get-Command Set-PSReadLineKeyHandler -ErrorAction SilentlyContinue)) {
        return
    }

    $current = Get-PSReadLineKeyHandler -Chord Enter |
        Where-Object Key -eq 'Enter' |
        Select-Object -First 1

    # Do not replace an unrelated custom Enter binding.
    if ($null -eq $current -or
        $current.Function -notin @('AcceptLine', 'ClawApiCaptureAutoQuote')) {
        return
    }

    $binding = @{
        Chord = 'Enter'
        BriefDescription = 'ClawApiCaptureAutoQuote'
        Description = 'Auto-quote bare URLs passed to api_capture.py'
        ScriptBlock = {
            param($key, $arg)

            try {
                [string]$line = ''
                [int]$cursor = 0
                [Microsoft.PowerShell.PSConsoleReadLine]::GetBufferState(
                    [ref]$line,
                    [ref]$cursor
                )

                $pattern = '(?ix)^\s*(?:python(?:\.exe)?|py(?:\.exe)?(?:\s+-\d(?:\.\d+)?)?)\s+(?:"(?:api_capture\.py|[^"]*[\\/]api_capture\.py)"|''(?:api_capture\.py|[^'']*[\\/]api_capture\.py)''|(?:api_capture\.py|[^\s''"]*[\\/]api_capture\.py))\s+(?<url>https?://[^\s''"`;|<>]*&[^\s''"`;|<>]*)(?=\s|$)'
                $match = [regex]::Match($line, $pattern)

                if ($match.Success) {
                    $url = $match.Groups['url']
                    $quotedUrl = "'" + $url.Value.Replace("'", "''") + "'"
                    [Microsoft.PowerShell.PSConsoleReadLine]::Replace(
                        $url.Index,
                        $url.Length,
                        $quotedUrl
                    )
                }
            }
            catch {
                # Never let this helper make Enter unusable.
            }
            finally {
                [Microsoft.PowerShell.PSConsoleReadLine]::AcceptLine($key, $arg)
            }
        }
    }

    if ((Get-PSReadLineOption).EditMode -eq 'Vi') {
        $binding.ViMode = 'Insert'
    }

    Set-PSReadLineKeyHandler @binding
}
# <<< ClawDataAPIWeb URL auto-quote <<<
'@

$blockPattern = (
    '(?ms)^' +
    [regex]::Escape($startMarker) +
    '\r?\n.*?^' +
    [regex]::Escape($endMarker) +
    '(?:\r?\n)?'
)

$existing = ""
if (Test-Path -LiteralPath $ProfilePath) {
    $existing = [System.IO.File]::ReadAllText($ProfilePath)
}
$withoutHook = [regex]::Replace($existing, $blockPattern, "")

if ($Uninstall) {
    if (Test-Path -LiteralPath $ProfilePath) {
        $remaining = $withoutHook.TrimEnd("`r", "`n")
        if ($remaining.Length -gt 0) {
            $remaining += [Environment]::NewLine
        }
        [System.IO.File]::WriteAllText(
            $ProfilePath,
            $remaining,
            [System.Text.UTF8Encoding]::new($false)
        )
    }
    if (Get-Command Set-PSReadLineKeyHandler -ErrorAction SilentlyContinue) {
        $current = Get-PSReadLineKeyHandler -Chord Enter |
            Where-Object Key -eq 'Enter' |
            Select-Object -First 1
        if ($null -ne $current -and $current.Function -eq 'ClawApiCaptureAutoQuote') {
            Set-PSReadLineKeyHandler -Key Enter -Function AcceptLine
        }
    }
    Write-Host "Removed ClawDataAPIWeb URL auto-quote from: $ProfilePath"
    return
}

$profileDirectory = Split-Path -Parent $ProfilePath
[System.IO.Directory]::CreateDirectory($profileDirectory) | Out-Null

$newContent = $withoutHook.TrimEnd("`r", "`n")
if ($newContent.Length -gt 0) {
    $newContent += [Environment]::NewLine + [Environment]::NewLine
}
$newContent += $hook.TrimEnd("`r", "`n") + [Environment]::NewLine

[System.IO.File]::WriteAllText(
    $ProfilePath,
    $newContent,
    [System.Text.UTF8Encoding]::new($false)
)

try {
    & ([scriptblock]::Create($hook))
}
catch {
    Write-Warning "Profile was updated, but the current terminal could not activate the hook: $_"
}

Write-Host "Installed ClawDataAPIWeb URL auto-quote in: $ProfilePath"
$current = Get-PSReadLineKeyHandler -Chord Enter -ErrorAction SilentlyContinue |
    Where-Object Key -eq 'Enter' |
    Select-Object -First 1
if ($null -ne $current -and $current.Function -eq 'ClawApiCaptureAutoQuote') {
    Write-Host "Hook is active in this terminal."
}
else {
    Write-Host "Run '. `$PROFILE' in this terminal, or open a new PowerShell window."
}
