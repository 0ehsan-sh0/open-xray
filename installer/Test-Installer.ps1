param(
    [Parameter(Mandatory)]
    [string]$InstallerPath,
    [string]$PreviousInstallerPath
)

$ErrorActionPreference = 'Stop'
$installedState = 5
$appDirectory = Join-Path $env:ProgramFiles 'Open Xray'
$appExecutable = Join-Path $appDirectory 'OpenXray.exe'
$desktop = Join-Path ([Environment]::GetFolderPath('CommonDesktopDirectory')) 'Open Xray.lnk'
$startMenu = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'Open Xray.lnk'
$workingDirectory = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$installer = New-Object -ComObject WindowsInstaller.Installer

function Get-ProductCode([string]$MsiPath) {
    $db = $installer.GetType().InvokeMember('OpenDatabase', 'InvokeMethod', $null, $installer, @($MsiPath, 0))
    $query = 'SELECT `Value` FROM `Property` WHERE `Property` = ''ProductCode'''
    $view = $db.GetType().InvokeMember('OpenView', 'InvokeMethod', $null, $db, @($query))
    $null = $view.GetType().InvokeMember('Execute', 'InvokeMethod', $null, $view, $null)
    $record = $view.GetType().InvokeMember('Fetch', 'InvokeMethod', $null, $view, $null)
    $record.GetType().InvokeMember('StringData', 'GetProperty', $null, $record, @(1))
}

function Get-ProductState([string]$ProductCode) {
    $installer.GetType().InvokeMember('ProductState', 'GetProperty', $null, $installer, @($ProductCode))
}

function Invoke-WindowsInstaller([string]$Operation, [string]$MsiPath, [string]$LogPath) {
    $arguments = "$Operation `"$MsiPath`" /qn /norestart /L*v `"$LogPath`""
    $process = Start-Process msiexec.exe -ArgumentList $arguments -Wait -PassThru -WindowStyle Hidden
    if ($process.ExitCode -ne 0) {
        if (Test-Path -LiteralPath $LogPath) { Get-Content -LiteralPath $LogPath -Tail 60 | Write-Host }
        throw "Windows Installer exited with code $($process.ExitCode)."
    }
}

if (Test-Path -LiteralPath $appExecutable) { throw 'Use a clean Windows test machine for the installer smoke test.' }
$msi = (Resolve-Path -LiteralPath $InstallerPath).Path
$product = Get-ProductCode $msi
$previous = $null
$previousProduct = $null
if ($PreviousInstallerPath) {
    $previous = (Resolve-Path -LiteralPath $PreviousInstallerPath).Path
    $previousProduct = Get-ProductCode $previous
    if ($previousProduct -eq $product) { throw 'Upgrade testing requires two distinct Windows Installer products.' }
}

$installLog = Join-Path $workingDirectory 'openxray-install.log'
try {
    if ($previous) {
        Invoke-WindowsInstaller '/i' $previous (Join-Path $workingDirectory 'openxray-previous-install.log')
        if ((Get-ProductState $previousProduct) -ne $installedState) { throw 'The previous release failed to register.' }
    }

    Invoke-WindowsInstaller '/i' $msi $installLog
    if ((Get-ProductState $product) -ne $installedState -or !(Test-Path -LiteralPath $appExecutable -PathType Leaf)) {
        throw 'The new Open Xray release was not installed.'
    }
    if ($previous) {
        if ((Get-ProductState $previousProduct) -eq $installedState) { throw 'The previous release is still registered.' }
        $log = Get-Content -LiteralPath $installLog -Raw
        $removal = [regex]::Match($log, '(?m)^Action ended [^\r\n]*: RemoveExistingProducts\. Return value 1\.')
        $copy = [regex]::Matches($log, '(?m)^Action start [^\r\n]*: InstallFiles\.') | Select-Object -Last 1
        if (!$removal.Success -or !$copy -or $removal.Index -ge $copy.Index) {
            throw 'Windows Installer did not finish removing the previous release before InstallFiles.'
        }
        Write-Output 'The previous release was removed successfully before the new files were installed.'
    }

    & (Join-Path $appDirectory 'engine/sing-box.exe') version
    if ($LASTEXITCODE -ne 0) { throw 'The installed OpenVPN engine could not start.' }
    $shell = New-Object -ComObject WScript.Shell
    foreach ($shortcut in @($desktop, $startMenu)) {
        if (!(Test-Path -LiteralPath $shortcut -PathType Leaf) -or $shell.CreateShortcut($shortcut).TargetPath -ne $appExecutable) {
            throw "The expected shortcut is missing or points to the wrong executable. $shortcut"
        }
    }
}
finally {
    if ((Get-ProductState $product) -eq $installedState) {
        Invoke-WindowsInstaller '/x' $msi (Join-Path $workingDirectory 'openxray-uninstall.log')
    }
    if ($previous -and (Get-ProductState $previousProduct) -eq $installedState) {
        Invoke-WindowsInstaller '/x' $previous (Join-Path $workingDirectory 'openxray-previous-uninstall.log')
    }
}
foreach ($path in @($appExecutable, $desktop, $startMenu)) {
    if (Test-Path -LiteralPath $path) { throw "A file remains after uninstall. $path" }
}
