# Builds / fetches the Windows x64 third-party engines into $env:OUT (default dist-in\):
#   aether.exe              (Rust, CluvexStudio/Aether v2.4.0 + vendored quiche)
#   psiphon-tunnel-core.exe (Go, ConsoleClient, shirokhorshid branch, pinned commit)
#   wintun.dll              (Wintun 0.14.1 amd64 signed binary, SHA-256 verified)
$ErrorActionPreference = "Stop"

$Out = if ($env:OUT) { $env:OUT } else { Join-Path (Get-Location) "dist-in" }
New-Item -ItemType Directory -Force -Path $Out | Out-Null
$Out = (Resolve-Path $Out).Path

$AetherTag = if ($env:AETHER_TAG) { $env:AETHER_TAG } else { "v2.4.0" }
$PsiphonCommit = if ($env:PSIPHON_COMMIT) { $env:PSIPHON_COMMIT } else { "83aa73b9b982e7421e00117f5b0c5aceb5dda452" }
$WintunUrl = "https://www.wintun.net/builds/wintun-0.14.1.zip"
$WintunSha256 = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"

function Assert-ExitCode([string]$Step) {
    if ($LASTEXITCODE -ne 0) {
        throw "$Step failed with exit code $LASTEXITCODE"
    }
}

# Keep work directory extremely short so MSBuild/CMake (boring-sys) stays well under Windows MAX_PATH (260 chars).
$WorkBase = if (Test-Path "D:\") { "D:\" } else { "$env:SystemDrive\" }
$Work = Join-Path $WorkBase ("s" + [System.Guid]::NewGuid().ToString("N").Substring(0, 4))
New-Item -ItemType Directory -Force -Path $Work | Out-Null

try {
    Write-Host "::group::aether $AetherTag"
    $AetherRepo = Join-Path $Work "a"
    git clone --quiet --depth 1 --branch $AetherTag "https://github.com/CluvexStudio/Aether.git" $AetherRepo
    Assert-ExitCode "git clone Aether"
    $AetherHead = (git -C $AetherRepo rev-parse HEAD).Trim()
    Assert-ExitCode "git rev-parse Aether"
    [System.IO.File]::WriteAllText((Join-Path $Out "aether.commit"), "$AetherHead`n", [System.Text.UTF8Encoding]::new($false))

    # Static CRT: aether.exe must run without the VC++ Redistributable.
    $env:RUSTFLAGS = "-C target-feature=+crt-static"
    Push-Location (Join-Path $AetherRepo "aether")
    try {
        cargo build --release --locked
        Assert-ExitCode "cargo build aether"
    } finally {
        Pop-Location
        Remove-Item Env:\RUSTFLAGS -ErrorAction SilentlyContinue
    }
    Copy-Item -Force (Join-Path $AetherRepo "aether\target\release\aether.exe") (Join-Path $Out "aether.exe")
    if (Test-Path (Join-Path $AetherRepo "LICENSE")) {
        Copy-Item -Force (Join-Path $AetherRepo "LICENSE") (Join-Path $Out "aether.LICENSE")
    }
    Write-Host "::endgroup::"

    Write-Host "::group::psiphon-tunnel-core"
    $PsiphonRepo = Join-Path $Work "p"
    git clone --quiet --depth 50 --branch shirokhorshid "https://github.com/CluvexStudio/psiphon-tunnel-core.git" $PsiphonRepo
    Assert-ExitCode "git clone psiphon"
    git -C $PsiphonRepo checkout --quiet $PsiphonCommit 2>$null
    if ($LASTEXITCODE -ne 0) {
        git -C $PsiphonRepo fetch --quiet --depth 1 origin $PsiphonCommit
        Assert-ExitCode "git fetch psiphon commit"
        git -C $PsiphonRepo checkout --quiet $PsiphonCommit
        Assert-ExitCode "git checkout psiphon commit"
    }
    $PsiphonHead = (git -C $PsiphonRepo rev-parse HEAD).Trim()
    Assert-ExitCode "git rev-parse psiphon"
    [System.IO.File]::WriteAllText((Join-Path $Out "psiphon.commit"), "$PsiphonHead`n", [System.Text.UTF8Encoding]::new($false))

    Push-Location $PsiphonRepo
    try {
        $env:CGO_ENABLED = "0"
        $env:GOOS = "windows"
        $env:GOARCH = "amd64"
        $env:GOFLAGS = "-mod=vendor"
        go build -trimpath -ldflags "-s -w -checklinkname=0" -o (Join-Path $Out "psiphon-tunnel-core.exe") ./ConsoleClient
        Assert-ExitCode "go build psiphon-tunnel-core"
    } finally {
        Pop-Location
    }
    if (Test-Path (Join-Path $PsiphonRepo "LICENSE")) {
        Copy-Item -Force (Join-Path $PsiphonRepo "LICENSE") (Join-Path $Out "psiphon.LICENSE")
    }
    Write-Host "::endgroup::"

    Write-Host "::group::wintun 0.14.1"
    $WintunZip = Join-Path $Work "w.zip"
    $WintunExtract = Join-Path $Work "w"
    Invoke-WebRequest -Uri $WintunUrl -OutFile $WintunZip -UseBasicParsing
    $ActualSha = (Get-FileHash -Algorithm SHA256 $WintunZip).Hash.ToLowerInvariant()
    if ($ActualSha -ne $WintunSha256) {
        throw "Wintun SHA-256 mismatch! expected $WintunSha256, got $ActualSha"
    }
    Expand-Archive -Path $WintunZip -DestinationPath $WintunExtract -Force
    $DllSrc = Join-Path $WintunExtract "wintun\bin\amd64\wintun.dll"
    if (-not (Test-Path $DllSrc)) {
        throw "wintun.dll not found in extracted archive at $DllSrc"
    }
    Copy-Item -Force $DllSrc (Join-Path $Out "wintun.dll")
    $WintunLic = Join-Path $WintunExtract "wintun\LICENSE.txt"
    if (Test-Path $WintunLic) {
        Copy-Item -Force $WintunLic (Join-Path $Out "wintun.LICENSE")
    }
    Write-Host "::endgroup::"

    foreach ($Req in @("aether.exe", "psiphon-tunnel-core.exe", "wintun.dll")) {
        $Path = Join-Path $Out $Req
        if (-not (Test-Path $Path) -or (Get-Item $Path).Length -le 0) {
            throw "Missing or empty engine binary: $Path"
        }
    }
    Get-ChildItem -Path $Out | Format-Table Name, Length -AutoSize
} finally {
    if (Test-Path $Work) {
        Remove-Item -Recurse -Force $Work -ErrorAction SilentlyContinue
    }
}
