$ErrorActionPreference = 'Stop'

function Invoke-CheckedProgram {
    param([string]$Program)
    & $Program @args
    if ($LASTEXITCODE -ne 0) { throw "$Program failed with exit code $LASTEXITCODE" }
}

Push-Location $PSScriptRoot
try {
    if ((go env GOOS) -ne 'windows' -or (go env GOARCH) -ne 'amd64') {
        throw 'Build on Windows with the Go windows/amd64 toolchain.'
    }
    $resource = 'rsrc_windows_amd64.syso'
    if (Test-Path -LiteralPath $resource) {
        throw "Move the existing $resource out of the project before building."
    }
    # The integration tests may launch the external core if one is present.
    $runtime = @(& "$PSScriptRoot\Test-Runtime.ps1" -AllowAbsentGroups)
    Push-Location frontend
    try {
        if (!(Test-Path node_modules)) { Invoke-CheckedProgram npm.cmd ci --no-audit --no-fund }
        Invoke-CheckedProgram npm.cmd run build
    } finally { Pop-Location }

    Invoke-CheckedProgram go test ./...

    # A previous build may be a working installation with its own profiles.
    $output = Join-Path $PSScriptRoot 'dist\DeffronConnect'
    if (Test-Path -LiteralPath $output) {
        $output += '-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
    }
    $bin = Join-Path $output 'bin'
    New-Item -ItemType Directory -Path $bin | Out-Null
    Invoke-CheckedProgram go build -trimpath -ldflags '-s -w' -o "$bin\myvpn-service.exe" ./cmd/myvpn-service
    $helperHash = (Get-FileHash -LiteralPath "$bin\myvpn-service.exe" -Algorithm SHA256).Hash.ToLowerInvariant()
    $desktopFlags = "-s -w -H windowsgui -X myvpn/internal/integrity.helperSHA256=$helperHash"
    try {
        Invoke-CheckedProgram go run ./cmd/gen-syso -ico build/windows/DeffronConnect.ico -o $resource
        Invoke-CheckedProgram go build -tags 'desktop,production' -trimpath -ldflags $desktopFlags -o "$output\DeffronConnect.exe" .
    } finally {
        if (Test-Path -LiteralPath $resource) { Remove-Item -LiteralPath $resource }
    }

    $version = (Get-Content -Raw -LiteralPath 'frontend/package.json' | ConvertFrom-Json).version
    $info = (Get-Item -LiteralPath "$output\DeffronConnect.exe").VersionInfo
    if ($info.ProductName -ne 'Deffron Connect' -or $info.ProductVersion -ne $version -or $info.FileVersion -ne "$version.0") {
        throw "Windows version information does not match the frontend release $version."
    }

    foreach ($entry in $runtime) {
        $to = Join-Path $bin $entry.File
        [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($to)) | Out-Null
        Copy-Item -LiteralPath (Join-Path 'bin' $entry.File) -Destination $to
    }
    if (Test-Path -LiteralPath 'bin\sing-box-LICENSE.txt' -PathType Leaf) {
        Copy-Item -LiteralPath 'bin\sing-box-LICENSE.txt' -Destination $bin
    }
    $copied = @(& "$PSScriptRoot\Test-Runtime.ps1" -BinDirectory $bin -AllowAbsentGroups)
    if ($copied.Count -ne $runtime.Count) { throw 'Runtime package changed during build.' }
    Copy-Item -LiteralPath 'internal\integrity\runtime.sha256' -Destination $output
    $sums = foreach ($file in 'DeffronConnect.exe', 'bin/myvpn-service.exe', 'runtime.sha256') {
        $hash = (Get-FileHash -LiteralPath (Join-Path $output $file) -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($file -eq 'bin/myvpn-service.exe' -and $hash -ne $helperHash) { throw 'Helper changed during build.' }
        "$hash  $file"
    }
    Set-Content -LiteralPath "$output\SHA256SUMS.txt" -Value $sums -Encoding ASCII
    if (!(Test-Path -LiteralPath "$bin\sing-box.exe")) {
        Write-Warning "Add the pinned sing-box.exe to $bin before connecting."
    }
    Write-Output "Built $output\DeffronConnect.exe"
} finally { Pop-Location }
