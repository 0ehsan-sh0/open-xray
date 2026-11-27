param(
    [string]$DestinationPath = (Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'OpenXray\engine'),
    [ValidateSet('X64', 'Arm64')]
    [string]$Architecture = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString(),
    [string]$ArchivePath
)

$ErrorActionPreference = 'Stop'
$version = '1.14.4'
$release = switch ($Architecture) {
    'X64'   { @{ Name = 'amd64'; Hash = '99185d75d314a07dbba4a130c8ad986cbeb629a07927975636b341ca61f991df' } }
    'Arm64' { @{ Name = 'arm64'; Hash = '8cd0a4d0cd8cd480be5731ac31f17038969a42d12add9feb6e031fd43d85bbae' } }
    default { throw 'Open Xray supports 64-bit x64 and ARM64 Windows.' }
}

$engineDirectory = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($DestinationPath)
$staging = Join-Path ([IO.Path]::GetTempPath()) ("OpenXray-engine-" + [Guid]::NewGuid().ToString('N'))
$package = "sing-box-$version-windows-$($release.Name)"
$archive = Join-Path $staging "$package.zip"
New-Item -ItemType Directory -Path $staging | Out-Null
try {
    $ProgressPreference = 'SilentlyContinue'
    if ($ArchivePath) {
        $archive = (Resolve-Path -LiteralPath $ArchivePath).Path
    }
    else {
        $download = "https://github.com/SagerNet/sing-box/releases/download/v$version/$package.zip"
        try {
            Invoke-WebRequest -Uri $download -OutFile $archive -TimeoutSec 90 -UseBasicParsing
        }
        catch {
            $metadata = Invoke-RestMethod "https://api.github.com/repos/SagerNet/sing-box/releases/tags/v$version" -TimeoutSec 25
            $assetId = ($metadata.assets | Where-Object name -EQ "$package.zip").id
            if (!$assetId) { throw }
            $assetRequest = @{
                Uri = "https://api.github.com/repos/SagerNet/sing-box/releases/assets/$assetId"
                Headers = @{ Accept = 'application/octet-stream' }
                OutFile = $archive
                TimeoutSec = 90
                UseBasicParsing = $true
            }
            Invoke-WebRequest @assetRequest
        }
    }

    if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ne $release.Hash) {
        throw 'The engine archive did not match the official SHA-256 checksum.'
    }
    Expand-Archive -LiteralPath $archive -DestinationPath $staging
    $payload = Join-Path $staging $package
    $engine = Join-Path $payload 'sing-box.exe'
    if (!(Test-Path -LiteralPath $engine -PathType Leaf)) { throw 'No engine executable was found in the archive.' }

    New-Item -ItemType Directory -Path $engineDirectory -Force | Out-Null
    Get-ChildItem -LiteralPath $payload -File | Where-Object Name -NE 'sing-box.exe' |
        Copy-Item -Destination $engineDirectory -Force
    Copy-Item -LiteralPath $engine -Destination $engineDirectory -Force
    Write-Output "Installed sing-box $version in $engineDirectory"
}
finally {
    $confirmedStaging = (Get-Item -LiteralPath $staging).FullName
    if ($confirmedStaging -eq [IO.Path]::GetFullPath($staging) -and
        (Split-Path $confirmedStaging -Leaf).StartsWith('OpenXray-engine-')) {
        Remove-Item -LiteralPath $confirmedStaging -Recurse -Force
    }
}
