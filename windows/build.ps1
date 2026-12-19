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
    try {
        Invoke-CheckedProgram go run ./cmd/gen-syso -ico build/windows/DeffronConnect.ico -o $resource
        Invoke-CheckedProgram go build -tags 'desktop,production' -trimpath -ldflags '-s -w -H windowsgui' -o "$output\DeffronConnect.exe" .
    } finally {
        if (Test-Path -LiteralPath $resource) { Remove-Item -LiteralPath $resource }
    }

    $version = (Get-Content -Raw -LiteralPath 'frontend/package.json' | ConvertFrom-Json).version
    $info = (Get-Item -LiteralPath "$output\DeffronConnect.exe").VersionInfo
    if ($info.ProductName -ne 'Deffron Connect' -or $info.ProductVersion -ne $version -or $info.FileVersion -ne "$version.0") {
        throw "Windows version information does not match the frontend release $version."
    }

    foreach ($name in 'sing-box.exe', 'sing-box-LICENSE.txt', 'wintun.dll') {
        if (Test-Path -LiteralPath "bin\$name" -PathType Leaf) {
            Copy-Item -LiteralPath "bin\$name" -Destination $bin
        }
    }
    if (Test-Path -LiteralPath 'bin\zapret\bin\winws.exe' -PathType Leaf) {
        Copy-Item -LiteralPath 'bin\zapret' -Destination $bin -Recurse
    }
    if (!(Test-Path -LiteralPath "$bin\sing-box.exe")) {
        Write-Warning "Add sing-box.exe to $bin before connecting."
    }
    Write-Output "Built $output\DeffronConnect.exe"
} finally { Pop-Location }
