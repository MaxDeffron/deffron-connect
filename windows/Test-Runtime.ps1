# Read-only. Only the source-controlled manifest supplies expected digests.
[CmdletBinding()]
param(
    [string]$BinDirectory = (Join-Path $PSScriptRoot 'bin'),
    [switch]$AllowAbsentGroups
)
$ErrorActionPreference = 'Stop'
$manifest = Join-Path $PSScriptRoot 'internal\integrity\runtime.sha256'
$entries = @(Get-Content -LiteralPath $manifest -Encoding UTF8)
if ($entries.Count -ne 46) { throw 'Unexpected runtime catalog size.' }
$hasDpi = Test-Path -LiteralPath (Join-Path $BinDirectory 'zapret')
$seen = @{}
$failed = 0
foreach ($entry in $entries) {
    if ($entry -cnotmatch '^([0-9a-f]{64})  (sing-box\.exe|wintun\.dll|zapret/(?:bin|lists|strategies)/[A-Za-z0-9_(). -]+)$') {
        throw 'Invalid runtime catalog entry.'
    }
    $expected, $relative = $Matches[1], $Matches[2]
    if ($seen.ContainsKey($relative) -or $relative.Contains('..')) { throw 'Invalid runtime catalog path.' }
    $seen[$relative] = $true
    $path = Join-Path $BinDirectory $relative
    $isDpi = $relative.StartsWith('zapret/')
    $state = 'Verified'
    try {
        if (!(Test-Path -LiteralPath $path)) {
            if ($AllowAbsentGroups -and (!$isDpi -or !$hasDpi)) { continue }
            $state = 'Missing'
        } else {
            $current = $BinDirectory
            foreach ($part in @('') + $relative.Split('/')) {
                if ($part) { $current = Join-Path $current $part }
                if ((Get-Item -LiteralPath $current -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
                    $state = 'Unsafe path'
                    break
                }
            }
            if ($state -eq 'Verified') {
                if (!(Test-Path -LiteralPath $path -PathType Leaf)) { $state = 'Unsafe path' }
                else {
                    $fullName = (Get-Item -LiteralPath $path -Force).FullName
                    $stream = [IO.File]::Open($fullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
                    try {
                        if ((Get-FileHash -InputStream $stream -Algorithm SHA256).Hash -ne $expected) { $state = 'Hash mismatch' }
                    } finally { $stream.Dispose() }
                }
            }
        }
    } catch {
        if ((($_.Exception.GetBaseException()).HResult -band 0xffff) -in 32, 33) { $state = 'In use' }
        else { $state = 'Read error' }
    }
    if ($state -ne 'Verified') { $failed++ }
    [PSCustomObject]@{ File = $relative; Status = $state }
}
if ($failed) { throw "Runtime verification failed for $failed file(s)." }
