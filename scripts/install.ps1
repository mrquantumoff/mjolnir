# Install a mjolnir release binary on Windows (x64 or ARM64).
#
# Downloads from the release's public URLs, so it needs no GitHub login or
# token. The release's SHA256SUMS must carry a valid signature by the release
# key below, the archive is checked against SHA256SUMS, and the binary must
# report the version of the release's tag. Only then is it installed and the
# install directory added to the user PATH.
#
# usage: scripts/install.ps1 [-Version v0.1.0] [-InstallDir DIR] [-Repo owner/name]
#   Each parameter defaults to MJOLNIR_VERSION, MJOLNIR_INSTALL_DIR and
#   MJOLNIR_REPO, then to latest, %LOCALAPPDATA%\Programs\mjolnir and
#   mrquantumoff/mjolnir. MJOLNIR_RELEASE_KEY and MJOLNIR_RELEASE_KEY_ML_DSA
#   replace the release keys when the repository is not the default one.
param(
    [string]$Version = $(if ($env:MJOLNIR_VERSION) { $env:MJOLNIR_VERSION } else { 'latest' }),
    [string]$InstallDir = $(if ($env:MJOLNIR_INSTALL_DIR) { $env:MJOLNIR_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'Programs\mjolnir' }),
    [string]$Repo = $(if ($env:MJOLNIR_REPO) { $env:MJOLNIR_REPO } else { 'mrquantumoff/mjolnir' })
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

# Base64 of the SubjectPublicKeyInfo DER of the ECDSA P-256 key that signs
# SHA256SUMS; the same string as RELEASE_KEY in src/update.rs.
$releaseKey = 'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEfCWNtshHxuxy4XyVXfa/O62yS79tJXqzlChtlVlBGHkHoF470qqwhXnhR/tVxC2a6H/M7miFldxmAlr8R/G1BA=='
# The same for the ML-DSA-65 key that also signs it, into SHA256SUMS.mldsa.sig;
# the same string as RELEASE_KEY_ML_DSA in src/update.rs.
$releaseKeyMlDsa = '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'
if ($Repo -ne 'mrquantumoff/mjolnir' -and $env:MJOLNIR_RELEASE_KEY) {
    $releaseKey = $env:MJOLNIR_RELEASE_KEY
}
if ($Repo -ne 'mrquantumoff/mjolnir' -and $env:MJOLNIR_RELEASE_KEY_ML_DSA) {
    $releaseKeyMlDsa = $env:MJOLNIR_RELEASE_KEY_ML_DSA
}

# True if $Signature, DER as openssl writes it, signs $Data under $Key, a
# key in the form of $releaseKey.
function Test-ReleaseSignature([string]$Key, [byte[]]$Data, [byte[]]$Signature) {
    try {
        # A P-256 SubjectPublicKeyInfo ends with the point's X and Y.
        $spki = [Convert]::FromBase64String($Key)
        $q = New-Object System.Security.Cryptography.ECPoint
        $q.X = $spki[-64..-33]
        $q.Y = $spki[-32..-1]
        $params = New-Object System.Security.Cryptography.ECParameters
        $params.Curve = [System.Security.Cryptography.ECCurve]::CreateFromFriendlyName('nistP256')
        $params.Q = $q
        $ecdsa = [System.Security.Cryptography.ECDsa]::Create()
        $ecdsa.ImportParameters($params)
        # VerifyData takes r and s as two 32-byte big-endian halves, while DER
        # holds SEQUENCE { INTEGER r, INTEGER s }, each with no leading zero
        # unless its top bit is set.
        $rs = New-Object byte[] 64
        $at = 2
        foreach ($half in 0, 32) {
            $len = $Signature[$at + 1]
            $skip = [Math]::Max(0, $len - 32)
            [Array]::Copy($Signature, $at + 2 + $skip, $rs, $half + 32 - $len + $skip, $len - $skip)
            $at += 2 + $len
        }
        $ecdsa.VerifyData($Data, $rs, [System.Security.Cryptography.HashAlgorithmName]::SHA256)
    } catch {
        $false
    }
}

# $true or $false for whether $Signature, raw ML-DSA-65 with an empty
# context, signs $Data under $Key, a key in the form of $releaseKeyMlDsa.
# $null when this .NET or OS cannot check ML-DSA: .NET 10 brings the MLDsa
# class, and it needs Windows 11 24H2 or later.
function Test-ReleaseMlDsaSignature([string]$Key, [byte[]]$Data, [byte[]]$Signature) {
    $type = 'System.Security.Cryptography.MLDsa' -as [type]
    if (-not $type -or -not $type::IsSupported) {
        return $null
    }
    try {
        $mldsa = $type::ImportSubjectPublicKeyInfo([Convert]::FromBase64String($Key))
        $mldsa.VerifyData($Data, $Signature, $null)
    } catch {
        $false
    }
}

# Throws unless the binary $Exe reports the version of tag $Tag. It runs
# through CreateProcess, since PowerShell would hand a file not named .exe
# to its file association instead.
function Assert-ReleaseVersion([string]$Exe, [string]$Tag) {
    $want = $Tag -replace '^v', ''
    $start = New-Object System.Diagnostics.ProcessStartInfo $Exe, '--version'
    $start.UseShellExecute = $false
    $start.RedirectStandardOutput = $true
    try {
        $process = [System.Diagnostics.Process]::Start($start)
        $got = $process.StandardOutput.ReadToEnd().Trim()
        $process.WaitForExit()
    } catch {
        throw "install: the release's binary does not run: $($_.Exception.Message)"
    }
    if ($got -ne "mjolnir $want") {
        throw "install: the release's binary reports version $($got -replace '^mjolnir ', ''), not $want"
    }
}

# The directory goes into the user PATH, so it must be one absolute
# filesystem path: a relative entry would resolve against whatever folder a
# later terminal starts in, and a ';' would split it into several entries.
if ($InstallDir.Contains(';')) {
    throw "install: the install directory must not contain ';', the PATH separator: $InstallDir"
}
$InstallDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($InstallDir)
if (-not [System.IO.Path]::IsPathRooted($InstallDir) -or $InstallDir -notmatch '^([A-Za-z]:\\|\\\\)') {
    throw "install: the install directory must be a filesystem path: $InstallDir"
}

$arch = switch ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture) {
    'X64' { 'x86_64' }
    'Arm64' { 'aarch64' }
    default { throw "install: no build for architecture $_" }
}
$asset = "mjolnir-$arch-pc-windows-msvc.zip"

# Every file comes from the tag latest redirects to, so they cannot come
# from different releases, and the binary's version can be checked against it.
if ($Version -eq 'latest') {
    try {
        $response = Invoke-WebRequest "https://github.com/$Repo/releases/latest" -Method Head -UseBasicParsing
    } catch {
        throw "install: cannot find the latest release of ${Repo}: $($_.Exception.Message)"
    }
    # Windows PowerShell and PowerShell 7 keep the redirected URL in different places.
    $latest = $response.BaseResponse.ResponseUri
    if (-not $latest) { $latest = $response.BaseResponse.RequestMessage.RequestUri }
    if ("$latest" -notmatch '/releases/tag/([^/?#]+)$') {
        throw "install: $Repo has no latest release"
    }
    $Version = $Matches[1]
}
$base = "https://github.com/$Repo/releases/download/$Version"

$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ([System.IO.Path]::GetRandomFileName())
New-Item -ItemType Directory $tmp | Out-Null
$exe = Join-Path $InstallDir 'mjolnir.exe'
$staged = "$exe.new"
try {
    foreach ($name in 'SHA256SUMS', 'SHA256SUMS.sig', 'SHA256SUMS.mldsa.sig', $asset) {
        try {
            Invoke-WebRequest "$base/$name" -OutFile (Join-Path $tmp $name) -UseBasicParsing
        } catch {
            throw "install: cannot download $name from $Repo ($Version): $($_.Exception.Message)"
        }
    }

    $sums = [System.IO.File]::ReadAllBytes((Join-Path $tmp 'SHA256SUMS'))
    $signature = [System.IO.File]::ReadAllBytes((Join-Path $tmp 'SHA256SUMS.sig'))
    if (-not (Test-ReleaseSignature $releaseKey $sums $signature)) {
        throw 'install: SHA256SUMS does not match its signature SHA256SUMS.sig'
    }
    $mlDsaSignature = [System.IO.File]::ReadAllBytes((Join-Path $tmp 'SHA256SUMS.mldsa.sig'))
    $mlDsaValid = Test-ReleaseMlDsaSignature $releaseKeyMlDsa $sums $mlDsaSignature
    if ($null -eq $mlDsaValid) {
        Write-Warning 'this system cannot check ML-DSA; checked the P-256 signature only'
    } elseif (-not $mlDsaValid) {
        throw 'install: SHA256SUMS does not match its ML-DSA signature SHA256SUMS.mldsa.sig'
    }
    $archive = Join-Path $tmp $asset
    $expected = Get-Content (Join-Path $tmp 'SHA256SUMS') |
        ForEach-Object { if ($_ -match "^([0-9a-f]{64})  $([regex]::Escape($asset))$") { $Matches[1] } }
    if (-not $expected -or (Get-FileHash $archive -Algorithm SHA256).Hash -ne $expected) {
        throw "install: checksum mismatch for $asset"
    }
    Expand-Archive $archive -DestinationPath $tmp
    New-Item -ItemType Directory -Force $InstallDir | Out-Null
    Copy-Item (Join-Path $tmp 'mjolnir.exe') $staged -Force
    Assert-ReleaseVersion $staged $Version
    Move-Item $staged $exe -Force
} finally {
    Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item $staged -Force -ErrorAction SilentlyContinue
}

Write-Host "installed $(& $exe --version) to $exe"
# Edit the registry value directly so entries like %USERPROFILE%\bin stay
# unexpanded; [Environment]::GetEnvironmentVariable would expand them.
$envKey = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
$userPath = $envKey.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
if (($userPath -split ';') -notcontains $InstallDir) {
    $envKey.SetValue('Path', (@($userPath.TrimEnd(';'), $InstallDir) -ne '' -join ';'), 'ExpandString')
    # Deleting an unset variable broadcasts WM_SETTINGCHANGE, so new terminals
    # pick up the new PATH without signing out.
    [Environment]::SetEnvironmentVariable('MJOLNIR_INSTALL_REFRESH', $null, 'User')
    Write-Host "added $InstallDir to the user PATH; open a new terminal to use it"
}
$envKey.Close()
