[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string] $BinaryPath,

    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string] $ConfigPath,

    [ValidatePattern('^[A-Fa-f0-9]{40}$')]
    [string] $ExpectedSignerThumbprint,

    [switch] $AllowUnsigned,
    [switch] $NoStart
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$TaskName = 'Tshell Endpoint Security (Portable)'
$TaskPath = '\'
$AgentFileName = 'tshell-agent.exe'
$ConfigFileName = 'tshell.toml'

function Assert-Administrator {
    if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
        throw 'Run this installer from 64-bit PowerShell on 64-bit Windows.'
    }
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    $administrator = [Security.Principal.WindowsBuiltInRole]::Administrator
    if (-not $principal.IsInRole($administrator)) {
        throw 'Run this installer from an elevated PowerShell session.'
    }
}

function Resolve-SafeSourceFile {
    param(
        [Parameter(Mandatory)] [string] $Path,
        [Parameter(Mandatory)] [string] $Purpose
    )

    if ($Path -notmatch '^[A-Za-z]:[\\/]') {
        throw "$Purpose must be an absolute local drive path; UNC and device paths are refused: $Path"
    }
    if ($Path.Length -gt 2 -and $Path.Substring(2).Contains(':')) {
        throw "$Purpose must not use an alternate data stream: $Path"
    }

    $fullPath = [IO.Path]::GetFullPath($Path)
    $drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($fullPath))
    if ($drive.DriveType -eq [IO.DriveType]::Network) {
        throw "$Purpose must not be on a mapped network drive: $fullPath"
    }
    $item = Get-Item -LiteralPath $fullPath -Force
    if ($item -isnot [IO.FileInfo]) {
        throw "$Purpose is not a regular file: $fullPath"
    }
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "$Purpose must not be a reparse point: $fullPath"
    }
    $ancestor = $item.Directory
    while ($null -ne $ancestor) {
        if (($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "$Purpose must not be beneath a reparse point: $($ancestor.FullName)"
        }
        $ancestor = $ancestor.Parent
    }
    return $item.FullName
}

function Get-FixedChildPath {
    param(
        [Parameter(Mandatory)] [string] $BasePath,
        [Parameter(Mandatory)] [string] $ChildName
    )

    if ([string]::IsNullOrWhiteSpace($BasePath)) {
        throw 'A required Windows managed-folder environment variable is empty.'
    }

    $baseFull = [IO.Path]::GetFullPath($BasePath).TrimEnd(
        [IO.Path]::DirectorySeparatorChar,
        [IO.Path]::AltDirectorySeparatorChar
    )
    $candidate = [IO.Path]::GetFullPath((Join-Path $baseFull $ChildName))
    $expected = $baseFull + [IO.Path]::DirectorySeparatorChar + $ChildName
    if (-not [string]::Equals(
        $candidate,
        $expected,
        [StringComparison]::OrdinalIgnoreCase
    )) {
        throw "Managed path escaped its fixed parent: $candidate"
    }
    return $candidate
}

function Assert-NotReparsePoint {
    param(
        [Parameter(Mandatory)] [string] $Path,
        [switch] $RequireDirectory
    )

    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if ($null -eq $item) {
        return
    }
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Managed path must not be a reparse point: $Path"
    }
    if ($RequireDirectory -and -not $item.PSIsContainer) {
        throw "Managed path is not a directory: $Path"
    }
}

function Set-PrivateDirectoryAcl {
    param([Parameter(Mandatory)] [string] $Path)

    $acl = Get-Acl -LiteralPath $Path
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($rule in @($acl.Access)) {
        [void] $acl.RemoveAccessRuleSpecific($rule)
    }

    $inheritance = [Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
        [Security.AccessControl.InheritanceFlags]::ObjectInherit
    foreach ($sidValue in @('S-1-5-18', 'S-1-5-32-544')) {
        $sid = [Security.Principal.SecurityIdentifier]::new($sidValue)
        $rule = [Security.AccessControl.FileSystemAccessRule]::new(
            $sid,
            [Security.AccessControl.FileSystemRights]::FullControl,
            $inheritance,
            [Security.AccessControl.PropagationFlags]::None,
            [Security.AccessControl.AccessControlType]::Allow
        )
        [void] $acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $Path -AclObject $acl
}

function Set-PrivateFileAcl {
    param([Parameter(Mandatory)] [string] $Path)

    $acl = Get-Acl -LiteralPath $Path
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($rule in @($acl.Access)) {
        [void] $acl.RemoveAccessRuleSpecific($rule)
    }

    foreach ($sidValue in @('S-1-5-18', 'S-1-5-32-544')) {
        $sid = [Security.Principal.SecurityIdentifier]::new($sidValue)
        $rule = [Security.AccessControl.FileSystemAccessRule]::new(
            $sid,
            [Security.AccessControl.FileSystemRights]::FullControl,
            [Security.AccessControl.AccessControlType]::Allow
        )
        [void] $acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $Path -AclObject $acl
}

function Set-PrivateTreeAcl {
    param([Parameter(Mandatory)] [string] $Root)

    Assert-NotReparsePoint -Path $Root -RequireDirectory
    Set-PrivateDirectoryAcl -Path $Root

    $pendingDirectories = [Collections.Generic.Stack[string]]::new()
    $pendingDirectories.Push($Root)
    while ($pendingDirectories.Count -gt 0) {
        $currentDirectory = $pendingDirectories.Pop()
        foreach ($item in Get-ChildItem -LiteralPath $currentDirectory -Force) {
            if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "Managed tree contains a reparse point: $($item.FullName)"
            }
            if ($item.PSIsContainer) {
                Set-PrivateDirectoryAcl -Path $item.FullName
                $pendingDirectories.Push($item.FullName)
            }
            else {
                Set-PrivateFileAcl -Path $item.FullName
            }
        }
    }
}

function Test-ValidSignature {
    param(
        [Parameter(Mandatory)] [string] $Path,
        [Parameter(Mandatory)] [string] $Purpose
    )

    $signature = Get-AuthenticodeSignature -FilePath $Path
    if ($signature.Status -ne [Management.Automation.SignatureStatus]::Valid) {
        if ($AllowUnsigned) {
            Write-Warning "$Purpose is not validly Authenticode-signed ($($signature.Status)); development override accepted."
            return
        }
        throw "$Purpose is not validly Authenticode-signed ($($signature.Status)). Use -AllowUnsigned only for local development."
    }
    if (-not [string]::IsNullOrWhiteSpace($ExpectedSignerThumbprint)) {
        $actualThumbprint = $signature.SignerCertificate.Thumbprint.Replace(' ', '')
        if (-not [string]::Equals(
            $actualThumbprint,
            $ExpectedSignerThumbprint,
            [StringComparison]::OrdinalIgnoreCase
        )) {
            throw "$Purpose signer certificate does not match the expected publisher thumbprint."
        }
    }
}

function Get-TomlServerValue {
    param(
        [Parameter(Mandatory)] [string] $Path,
        [Parameter(Mandatory)] [string] $Key
    )

    $section = ''
    $basicPattern = '^' + [regex]::Escape($Key) + '\s*=\s*"([^"]*)"\s*(?:#.*)?$'
    $literalPattern = '^' + [regex]::Escape($Key) + "\s*=\s*'([^']*)'\s*(?:#.*)?$"
    foreach ($line in [IO.File]::ReadAllLines($Path)) {
        $trimmed = $line.Trim()
        if ($trimmed -eq '' -or $trimmed.StartsWith('#')) {
            continue
        }
        if ($trimmed -match '^\[([^\]]+)\]$') {
            $section = $Matches[1].Trim()
            continue
        }
        if ($section -ne 'server') {
            continue
        }
        if ($trimmed -match $basicPattern) {
            return $Matches[1]
        }
        if ($trimmed -match $literalPattern) {
            return $Matches[1]
        }
    }
    return $null
}

# The scheduled task runs non-interactively, where `serve` deliberately refuses
# to start without a real bearer token. Without this check the installer would
# register a task, start a process that exits immediately, and still report
# success, leaving an operator believing the endpoint is protected.
function Assert-ServiceReadyConfig {
    param([Parameter(Mandatory)] [string] $Path)

    $token = Get-TomlServerValue -Path $Path -Key 'bearer_token'
    if ($null -eq $token) {
        throw ("Configuration does not set [server] bearer_token. A non-interactive " +
            "'serve' refuses to start without one, so this endpoint would be installed " +
            "but unprotected: $Path")
    }
    if ($token -match '\s') {
        throw '[server] bearer_token must not contain whitespace.'
    }
    $placeholders = @(
        'REPLACE_ME',
        'CHANGE_ME',
        'replace-with-at-least-32-random-characters'
    )
    if ($placeholders -contains $token) {
        throw ('[server] bearer_token is still the documented placeholder. Generate a ' +
            'unique cryptographically random value for every endpoint.')
    }
    # The agent measures the token in UTF-8 bytes; match that exactly.
    $tokenBytes = [Text.Encoding]::UTF8.GetByteCount($token)
    if ($tokenBytes -lt 32) {
        throw "[server] bearer_token must be at least 32 non-whitespace characters; found $tokenBytes."
    }

    $bind = Get-TomlServerValue -Path $Path -Key 'bind'
    if ($null -ne $bind) {
        $address = $bind
        $separator = $address.LastIndexOf(':')
        if ($separator -ge 0) {
            $address = $address.Substring(0, $separator)
        }
        $address = $address.Trim('[]')
        $parsed = [Net.IPAddress]::None
        if (-not [Net.IPAddress]::TryParse($address, [ref] $parsed)) {
            throw "[server] bind is not a valid socket address: $bind"
        }
        if (-not [Net.IPAddress]::IsLoopback($parsed)) {
            throw "[server] bind must be an explicit loopback address; refusing $bind"
        }
    }
}

# `serve` runs until stopped, so a task that is no longer running shortly after
# start has exited with an error. Report that instead of claiming coverage.
function Assert-TaskIsRunning {
    param([int] $TimeoutSeconds = 10)

    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    $state = 'Unknown'
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Milliseconds 250
        $state = (Get-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName).State
        if ($state -eq 'Running') {
            return
        }
    }
    $info = Get-ScheduledTaskInfo -TaskPath $TaskPath -TaskName $TaskName
    $lastResult = '0x{0:X8}' -f $info.LastTaskResult
    throw ("Task '$TaskName' was registered but is not running (state '$state', last " +
        "result $lastResult). THIS ENDPOINT IS NOT PROTECTED. Review the configuration " +
        'and the agent output, then re-run the installer.')
}

function Install-FileAtomically {
    param(
        [Parameter(Mandatory)] [string] $Source,
        [Parameter(Mandatory)] [string] $Destination
    )

    Assert-NotReparsePoint -Path $Destination
    if ([string]::Equals(
        [IO.Path]::GetFullPath($Source),
        [IO.Path]::GetFullPath($Destination),
        [StringComparison]::OrdinalIgnoreCase
    )) {
        return
    }

    $destinationDirectory = Split-Path -Parent $Destination
    $temporaryName = '.' + [IO.Path]::GetFileName($Destination) + '.' +
        [guid]::NewGuid().ToString('N') + '.tmp'
    $temporaryPath = Join-Path $destinationDirectory $temporaryName
    try {
        Copy-Item -LiteralPath $Source -Destination $temporaryPath
        Move-Item -LiteralPath $temporaryPath -Destination $Destination -Force
    }
    finally {
        Remove-Item -LiteralPath $temporaryPath -Force -ErrorAction SilentlyContinue
    }
}

Assert-Administrator

$resolvedBinary = Resolve-SafeSourceFile -Path $BinaryPath -Purpose 'Agent executable'
$resolvedConfig = Resolve-SafeSourceFile -Path $ConfigPath -Purpose 'Configuration'
Test-ValidSignature -Path $resolvedBinary -Purpose 'Agent executable'
# Fail before touching the system, so a rejected configuration never leaves a
# half-installed endpoint behind.
Assert-ServiceReadyConfig -Path $resolvedConfig

$programFilesRoot = [Environment]::GetFolderPath(
    [Environment+SpecialFolder]::ProgramFiles
)
$programDataRoot = [Environment]::GetFolderPath(
    [Environment+SpecialFolder]::CommonApplicationData
)
$installRoot = Get-FixedChildPath -BasePath $programFilesRoot -ChildName 'Tshell'
$dataRoot = Get-FixedChildPath -BasePath $programDataRoot -ChildName 'Tshell'
$configRoot = Get-FixedChildPath -BasePath $dataRoot -ChildName 'config'
$destinationBinary = Join-Path $installRoot $AgentFileName
$destinationConfig = Join-Path $configRoot $ConfigFileName

$existingTask = Get-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -ErrorAction SilentlyContinue
if ($null -ne $existingTask) {
    Stop-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -ErrorAction SilentlyContinue
    for ($attempt = 0; $attempt -lt 20; $attempt++) {
        $taskState = (Get-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName).State
        if ($taskState -ne 'Running') {
            break
        }
        Start-Sleep -Milliseconds 250
    }
    if ((Get-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName).State -eq 'Running') {
        throw "Existing task did not stop within five seconds: $TaskName"
    }
}

Assert-NotReparsePoint -Path $installRoot -RequireDirectory
Assert-NotReparsePoint -Path $dataRoot -RequireDirectory
Assert-NotReparsePoint -Path $configRoot -RequireDirectory
Assert-NotReparsePoint -Path $destinationBinary
Assert-NotReparsePoint -Path $destinationConfig

[IO.Directory]::CreateDirectory($installRoot) | Out-Null
[IO.Directory]::CreateDirectory($dataRoot) | Out-Null
[IO.Directory]::CreateDirectory($configRoot) | Out-Null
Set-PrivateTreeAcl -Root $installRoot
Set-PrivateTreeAcl -Root $dataRoot

Install-FileAtomically -Source $resolvedBinary -Destination $destinationBinary
Install-FileAtomically -Source $resolvedConfig -Destination $destinationConfig
Set-PrivateFileAcl -Path $destinationBinary
Set-PrivateFileAcl -Path $destinationConfig
Test-ValidSignature -Path $destinationBinary -Purpose 'Installed agent executable'

$actionArguments = '--config "' + $destinationConfig + '" serve'
$action = New-ScheduledTaskAction `
    -Execute $destinationBinary `
    -Argument $actionArguments `
    -WorkingDirectory $dataRoot
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal `
    -UserId 'SYSTEM' `
    -LogonType ServiceAccount `
    -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -StartWhenAvailable `
    -RestartCount 10 `
    -RestartInterval (New-TimeSpan -Minutes 1) `
    -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -MultipleInstances IgnoreNew
$task = New-ScheduledTask `
    -Action $action `
    -Trigger $trigger `
    -Principal $principal `
    -Settings $settings `
    -Description 'Self-contained Tshell scanner and post-observation watcher; no Defender/AMSI verdict dependency or kernel enforcement.'

Register-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -InputObject $task -Force | Out-Null
if (-not $NoStart) {
    Start-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName
    Assert-TaskIsRunning
}

Write-Host "Installed '$TaskName' at '$destinationBinary'."
if ($NoStart) {
    Write-Host 'The task was not started; the endpoint is not protected until it runs.'
}
else {
    Write-Host 'The task is running. Confirm the agent health endpoint before treating this host as covered.'
}
Write-Host 'Malware verdicts come from the bundled Tshell scanner and local rules, not Defender or AMSI.'
Write-Host 'This Task Scheduler fallback is post-observation protection, not a minifilter or SCM service.'
