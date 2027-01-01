# Packages Windows x64 binaries from $In (default dist-in\) into $Out (default dist-win\):
#   sepehr-<v>-windows-x64-portable.zip
#   Sepehr-<v>-windows-x64-setup.exe  (NSIS installer)
param(
    [Parameter(Mandatory = $true)]
    [string]$Version
)

$ErrorActionPreference = "Stop"
$V = $Version.TrimStart("v")
# $V lands in file names and in the generated NSIS script: accept nothing but a version number.
if ($V -notmatch '^\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?$') {
    throw "Invalid version: $Version"
}
$Root = (Get-Location).Path
$In = if ($env:IN) { $env:IN } else { Join-Path $Root "dist-in" }
$Out = if ($env:OUT) { $env:OUT } else { Join-Path $Root "dist-win" }
$Build = Join-Path $Root "build-pkg-win"

if (Test-Path $Build) { Remove-Item -Recurse -Force $Build }
New-Item -ItemType Directory -Force -Path $Out, $Build | Out-Null
$In = (Resolve-Path $In).Path
$Out = (Resolve-Path $Out).Path

$RequiredBins = @(
    "sepehr.exe",
    "sepehr-desktop.exe",
    "sepehr-helper.exe",
    "aether.exe",
    "psiphon-tunnel-core.exe",
    "wintun.dll"
)
foreach ($f in $RequiredBins) {
    $p = Join-Path $In $f
    if (-not (Test-Path $p) -or (Get-Item $p).Length -le 0) {
        throw "Missing required binary: $p"
    }
}

# Regression guard: no shipped executable may need the VC++ Redistributable.
foreach ($f in ($RequiredBins | Where-Object { $_ -like "*.exe" })) {
    $ascii = [System.Text.Encoding]::ASCII.GetString([System.IO.File]::ReadAllBytes((Join-Path $In $f)))
    if ($ascii -match "(?i)VCRUNTIME140(_1)?\.dll\x00") {
        throw "$f imports VCRUNTIME140.dll (the static CRT flag was not applied)"
    }
}

# Generate THIRD_PARTY_NOTICES.md (UTF-8 without BOM)
$NoticesPath = Join-Path $Build "THIRD_PARTY_NOTICES.md"
$env:PYTHONIOENCODING = "utf-8"
$env:PYTHONUTF8 = "1"
$Py = if (Get-Command python -ErrorAction SilentlyContinue) { "python" } else { "python3" }
$NoticesText = & $Py (Join-Path $Root "scripts\gen-notices.py") $In
if ($LASTEXITCODE -ne 0) {
    throw "gen-notices.py failed with exit code $LASTEXITCODE"
}
[System.IO.File]::WriteAllText($NoticesPath, ($NoticesText -join "`n") + "`n", [System.Text.UTF8Encoding]::new($false))

# ---- Portable ZIP ----
$StageName = "sepehr-$V-windows-x64-portable"
$StageDir = Join-Path $Build $StageName
New-Item -ItemType Directory -Force -Path $StageDir | Out-Null
foreach ($f in $RequiredBins) {
    Copy-Item -Force (Join-Path $In $f) (Join-Path $StageDir $f)
}
Copy-Item -Force (Join-Path $Root "LICENSE") (Join-Path $StageDir "LICENSE")
Copy-Item -Force (Join-Path $Root "README.md") (Join-Path $StageDir "README.md")
Copy-Item -Force $NoticesPath (Join-Path $StageDir "THIRD_PARTY_NOTICES.md")
if (Test-Path (Join-Path $In "wintun.LICENSE")) {
    Copy-Item -Force (Join-Path $In "wintun.LICENSE") (Join-Path $StageDir "wintun.LICENSE")
}

$ZipPath = Join-Path $Out "$StageName.zip"
if (Test-Path $ZipPath) { Remove-Item -Force $ZipPath }
Compress-Archive -Path "$StageDir\*" -DestinationPath $ZipPath -Force

# ---- NSIS Installer ----
$MakeNsis = Get-Command makensis -ErrorAction SilentlyContinue
if (-not $MakeNsis) {
    $FallbackNsis = "C:\Program Files (x86)\NSIS\makensis.exe"
    if (Test-Path $FallbackNsis) {
        $MakeNsisPath = $FallbackNsis
    } else {
        throw "makensis.exe not found; install NSIS first (e.g. choco install nsis -y)"
    }
} else {
    $MakeNsisPath = $MakeNsis.Source
}

$IconPath = (Resolve-Path (Join-Path $Root "apps\desktop\src-tauri\icons\icon.ico")).Path
$SetupPath = Join-Path $Out "Sepehr-$V-windows-x64-setup.exe"
$TotalKb = [int][math]::Ceiling(((Get-ChildItem -Path $StageDir -Recurse -File | Measure-Object -Property Length -Sum).Sum) / 1024)
# Numeric 4-part version for VIProductVersion (strip any pre-release suffix)
$BaseVer = ($V -split "-")[0]
$VerParts = @($BaseVer -split "\.")
while ($VerParts.Count -lt 3) { $VerParts += "0" }
$ViVer = "$($VerParts[0]).$($VerParts[1]).$($VerParts[2]).0"

$NsiPath = Join-Path $Build "sepehr.nsi"
$NsiContent = @"
Unicode True
!include "MUI2.nsh"
!include "x64.nsh"
!include "LogicLib.nsh"

Name "Sepehr $V"
OutFile "$SetupPath"
InstallDir "`$PROGRAMFILES64\Sepehr"
InstallDirRegKey HKLM "Software\Sepehr" "InstallDir"
RequestExecutionLevel admin
SetCompressor /SOLID lzma

VIProductVersion "$ViVer"
VIAddVersionKey "ProductName" "Sepehr"
VIAddVersionKey "CompanyName" "Sepehr contributors"
VIAddVersionKey "LegalCopyright" "MIT License"
VIAddVersionKey "FileDescription" "Sepehr Windows Installer"
VIAddVersionKey "FileVersion" "$V"
VIAddVersionKey "ProductVersion" "$V"

!define MUI_ICON "$IconPath"
!define MUI_UNICON "$IconPath"
!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_RUN "`$INSTDIR\sepehr-desktop.exe"
!define MUI_FINISHPAGE_RUN_TEXT "Launch Sepehr"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE "$Root\LICENSE"
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"

Function .onInit
  SetRegView 64
  # Warn (in interactive installs) if WebView2 Runtime is missing.
  ReadRegStr `$0 HKLM "SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}" "pv"
  `${If} `$0 == ""
    ReadRegStr `$0 HKCU "Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}" "pv"
  `${EndIf}
  `${If} `$0 == ""
    `${IfNot} `${Silent}
      MessageBox MB_ICONEXCLAMATION|MB_OK "Microsoft Edge WebView2 Runtime was not detected.`$\r`$\n`$\r`$\nSepehr Desktop needs WebView2 Runtime to display its interface (it is preinstalled on Windows 11 and updated Windows 10). You can download it from https://go.microsoft.com/fwlink/p/?LinkId=2124703"
    `${EndIf}
  `${EndIf}
FunctionEnd

Section "Sepehr" SecMain
  SectionIn RO
  SetRegView 64

  # Stop every Sepehr process (a running engine keeps its .exe locked), remove stale TUN routes
  # and give the user back their own proxy settings.
  nsExec::ExecToStack '"`$SYSDIR\taskkill.exe" /F /IM sepehr-desktop.exe'
  Pop `$0
  Pop `$1
  nsExec::ExecToStack '"`$SYSDIR\taskkill.exe" /F /IM sepehr.exe'
  Pop `$0
  Pop `$1
  nsExec::ExecToStack '"`$SYSDIR\taskkill.exe" /F /IM sepehr-helper.exe'
  Pop `$0
  Pop `$1
  nsExec::ExecToStack '"`$SYSDIR\taskkill.exe" /F /IM aether.exe'
  Pop `$0
  Pop `$1
  nsExec::ExecToStack '"`$SYSDIR\taskkill.exe" /F /IM psiphon-tunnel-core.exe'
  Pop `$0
  Pop `$1
  # a killed process keeps its .exe locked for a moment
  Sleep 1500
  `${If} `${FileExists} "`$INSTDIR\sepehr-helper.exe"
    nsExec::ExecToStack '"`$INSTDIR\sepehr-helper.exe" cleanup'
    Pop `$0
    Pop `$1
  `${EndIf}
  `${If} `${FileExists} "`$INSTDIR\sepehr.exe"
    nsExec::ExecToStack '"`$INSTDIR\sepehr.exe" disconnect'
    Pop `$0
    Pop `$1
  `${EndIf}

  SetOutPath "`$INSTDIR"
  File "$StageDir\sepehr-desktop.exe"
  File "$StageDir\sepehr.exe"
  File "$StageDir\sepehr-helper.exe"
  File "$StageDir\aether.exe"
  File "$StageDir\psiphon-tunnel-core.exe"
  File "$StageDir\wintun.dll"
  File "$StageDir\LICENSE"
  File "$StageDir\README.md"
  File "$StageDir\THIRD_PARTY_NOTICES.md"

  WriteUninstaller "`$INSTDIR\uninstall.exe"
  WriteRegStr HKLM "Software\Sepehr" "InstallDir" "`$INSTDIR"

  CreateDirectory "`$SMPROGRAMS\Sepehr"
  CreateShortcut "`$SMPROGRAMS\Sepehr\Sepehr.lnk" "`$INSTDIR\sepehr-desktop.exe" "" "`$INSTDIR\sepehr-desktop.exe" 0
  CreateShortcut "`$SMPROGRAMS\Sepehr\Uninstall Sepehr.lnk" "`$INSTDIR\uninstall.exe"
  CreateShortcut "`$DESKTOP\Sepehr.lnk" "`$INSTDIR\sepehr-desktop.exe" "" "`$INSTDIR\sepehr-desktop.exe" 0

  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Sepehr" "DisplayName" "Sepehr"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Sepehr" "DisplayVersion" "$V"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Sepehr" "Publisher" "Sepehr contributors"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Sepehr" "URLInfoAbout" "https://github.com/w15800974-debug/sepehr"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Sepehr" "DisplayIcon" "`$INSTDIR\sepehr-desktop.exe"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Sepehr" "UninstallString" '"`$INSTDIR\uninstall.exe"'
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Sepehr" "QuietUninstallString" '"`$INSTDIR\uninstall.exe" /S'
  WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Sepehr" "EstimatedSize" $TotalKb
  WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Sepehr" "NoModify" 1
  WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Sepehr" "NoRepair" 1
SectionEnd

Section "Uninstall"
  SetRegView 64
  # Stop every Sepehr process (a running engine keeps its .exe locked), remove stale TUN routes
  # and give the user back their own proxy settings.
  nsExec::ExecToStack '"`$SYSDIR\taskkill.exe" /F /IM sepehr-desktop.exe'
  Pop `$0
  Pop `$1
  nsExec::ExecToStack '"`$SYSDIR\taskkill.exe" /F /IM sepehr.exe'
  Pop `$0
  Pop `$1
  nsExec::ExecToStack '"`$SYSDIR\taskkill.exe" /F /IM sepehr-helper.exe'
  Pop `$0
  Pop `$1
  nsExec::ExecToStack '"`$SYSDIR\taskkill.exe" /F /IM aether.exe'
  Pop `$0
  Pop `$1
  nsExec::ExecToStack '"`$SYSDIR\taskkill.exe" /F /IM psiphon-tunnel-core.exe'
  Pop `$0
  Pop `$1
  # a killed process keeps its .exe locked for a moment
  Sleep 1500
  `${If} `${FileExists} "`$INSTDIR\sepehr-helper.exe"
    nsExec::ExecToStack '"`$INSTDIR\sepehr-helper.exe" cleanup'
    Pop `$0
    Pop `$1
  `${EndIf}
  `${If} `${FileExists} "`$INSTDIR\sepehr.exe"
    nsExec::ExecToStack '"`$INSTDIR\sepehr.exe" disconnect'
    Pop `$0
    Pop `$1
  `${EndIf}
  Delete "`$SMPROGRAMS\Sepehr\Sepehr.lnk"
  Delete "`$SMPROGRAMS\Sepehr\Uninstall Sepehr.lnk"
  RMDir "`$SMPROGRAMS\Sepehr"
  Delete "`$DESKTOP\Sepehr.lnk"

  Delete "`$INSTDIR\sepehr-desktop.exe"
  Delete "`$INSTDIR\sepehr.exe"
  Delete "`$INSTDIR\sepehr-helper.exe"
  Delete "`$INSTDIR\aether.exe"
  Delete "`$INSTDIR\psiphon-tunnel-core.exe"
  Delete "`$INSTDIR\wintun.dll"
  Delete "`$INSTDIR\LICENSE"
  Delete "`$INSTDIR\README.md"
  Delete "`$INSTDIR\THIRD_PARTY_NOTICES.md"
  Delete "`$INSTDIR\uninstall.exe"
  RMDir "`$INSTDIR"

  DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Sepehr"
  DeleteRegKey HKLM "Software\Sepehr"
SectionEnd
"@
[System.IO.File]::WriteAllText($NsiPath, $NsiContent, [System.Text.UTF8Encoding]::new($false))

& $MakeNsisPath /V3 $NsiPath
if ($LASTEXITCODE -ne 0) {
    throw "makensis failed with exit code $LASTEXITCODE"
}

foreach ($Artifact in @($ZipPath, $SetupPath)) {
    if (-not (Test-Path $Artifact) -or (Get-Item $Artifact).Length -le 0) {
        throw "Expected package missing or empty: $Artifact"
    }
}
Get-ChildItem -Path $Out | Format-Table Name, Length -AutoSize
