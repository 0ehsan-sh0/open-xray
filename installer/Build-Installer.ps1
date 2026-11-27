param(
    [Parameter(Mandatory)]
    [string]$Version,
    [string]$OutputDirectory = (Join-Path (Split-Path $PSScriptRoot) 'artifacts\installer'),
    [string]$EngineArchivePath
)

$ErrorActionPreference = 'Stop'
if ($Version -cnotmatch '^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,4})$') {
    throw 'Use a version in the form MAJOR.MINOR.PATCH.'
}
$msiVersion = [version]$Version
if ($msiVersion.Major -gt 255 -or $msiVersion.Minor -gt 255 -or $msiVersion.Build -gt 65535) {
    throw 'MSI versions must fit within 255.255.65535.'
}

$repository = Split-Path $PSScriptRoot
$output = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
if ($EngineArchivePath) {
    $EngineArchivePath = (Resolve-Path -LiteralPath $EngineArchivePath).Path
}
$temporaryRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$staging = Join-Path $temporaryRoot ("OpenXray-msi-" + [Guid]::NewGuid().ToString('N'))
$payload = Join-Path $staging 'payload'
New-Item -ItemType Directory -Path $staging | Out-Null
Push-Location -LiteralPath $repository
try {
    dotnet tool restore
    if ($LASTEXITCODE -ne 0) { throw 'WiX tool restore failed.' }

    dotnet publish src/OpenXray.Windows/OpenXray.Windows.csproj -c Release -r win-x64 --self-contained true -o $payload `
        -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:DebugType=None -p:DebugSymbols=false "-p:Version=$Version"
    if ($LASTEXITCODE -ne 0) { throw 'Publishing the desktop app failed.' }
    $appFiles = @(Get-ChildItem -LiteralPath $payload -File -Recurse)
    if ($appFiles.Count -ne 1 -or $appFiles[0].Name -ne 'OpenXray.exe') {
        throw 'The WPF publish must produce one self-contained OpenXray.exe. Review any additional payload before packaging.'
    }

    $engineFolder = Join-Path $payload 'engine'
    & (Join-Path $repository 'Install-Engine.ps1') -Architecture X64 -DestinationPath $engineFolder -ArchivePath $EngineArchivePath
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'licenses\GPL-3.0.txt') -Destination $engineFolder
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'licenses\ThirdPartyNotices.txt') -Destination $payload
    $runtimeLicenses = Join-Path $payload 'licenses'
    New-Item -ItemType Directory -Path $runtimeLicenses | Out-Null
    Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'licenses') -File |
        Where-Object Name -Match '^(runtime|wpf|bouncycastle)-' | Copy-Item -Destination $runtimeLicenses

    New-Item -ItemType Directory -Path $output -Force | Out-Null
    $msi = Join-Path $output "OpenXray-$Version-win-x64.msi"
    $assets = Join-Path $repository 'src\OpenXray.Windows\Assets'
    dotnet tool run wix -- build installer/OpenXray.wxs -arch x64 -pdbtype none -bindpath "Payload=$payload" `
        -bindpath "Assets=$assets" -d "ProductVersion=$Version" -o $msi
    if ($LASTEXITCODE -ne 0) { throw 'Building the MSI failed.' }

    $hash = (Get-FileHash -LiteralPath $msi -Algorithm SHA256).Hash.ToLowerInvariant()
    [IO.File]::WriteAllText("$msi.sha256", "$hash  $(Split-Path $msi -Leaf)`n", [Text.Encoding]::ASCII)
    Write-Output "Built $msi"
}
finally {
    Pop-Location
    $confirmedStaging = (Get-Item -LiteralPath $staging).FullName
    if ($confirmedStaging -eq [IO.Path]::GetFullPath($staging) -and
        $confirmedStaging.StartsWith($temporaryRoot, [StringComparison]::OrdinalIgnoreCase) -and
        (Split-Path $confirmedStaging -Leaf).StartsWith('OpenXray-msi-')) {
        Remove-Item -LiteralPath $confirmedStaging -Recurse -Force
    }
}
