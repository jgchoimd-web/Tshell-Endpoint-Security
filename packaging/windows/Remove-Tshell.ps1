[CmdletBinding()]
param(
    [switch] $PurgeData
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$TaskName = 'Tshell Endpoint Security (Portable)'
$TaskPath = '\'
$AgentFileName = 'tshell-agent.exe'

function Assert-Administrator {
    if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
        throw 'Run this remover from 64-bit PowerShell on 64-bit Windows.'
    }
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    $administrator = [Security.Principal.WindowsBuiltInRole]::Administrator
    if (-not $principal.IsInRole($administrator)) {
        throw 'Run this remover from an elevated PowerShell session.'
    }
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
        throw "Refusing reparse-point managed path: $Path"
    }
    if ($RequireDirectory -and -not $item.PSIsContainer) {
        throw "Managed path is not a directory: $Path"
    }
}

function Remove-FixedTree {
    param(
        [Parameter(Mandatory)] [string] $Path,
        [Parameter(Mandatory)] [string] $ExpectedPath
    )

    $fullPath = [IO.Path]::GetFullPath($Path)
    $fullExpected = [IO.Path]::GetFullPath($ExpectedPath)
    if (-not [string]::Equals(
        $fullPath,
        $fullExpected,
        [StringComparison]::OrdinalIgnoreCase
    )) {
        throw "Internal safety check rejected purge path: $fullPath"
    }
    if ([IO.Path]::GetPathRoot($fullPath) -eq $fullPath) {
        throw 'Refusing to purge a volume root.'
    }

    Assert-NotReparsePoint -Path $fullPath -RequireDirectory
    if (-not (Test-Path -LiteralPath $fullPath -PathType Container)) {
        return
    }

    $pendingDirectories = [Collections.Generic.Stack[string]]::new()
    $pendingDirectories.Push($fullPath)
    while ($pendingDirectories.Count -gt 0) {
        $currentDirectory = $pendingDirectories.Pop()
        foreach ($item in Get-ChildItem -LiteralPath $currentDirectory -Force) {
            if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "Refusing recursive purge because a nested reparse point exists: $($item.FullName)"
            }
            if ($item.PSIsContainer) {
                $pendingDirectories.Push($item.FullName)
            }
        }
    }

    Remove-Item -LiteralPath $fullPath -Recurse -Force
}

Assert-Administrator

$programFilesRoot = [Environment]::GetFolderPath(
    [Environment+SpecialFolder]::ProgramFiles
)
$programDataRoot = [Environment]::GetFolderPath(
    [Environment+SpecialFolder]::CommonApplicationData
)
$installRoot = Get-FixedChildPath -BasePath $programFilesRoot -ChildName 'Tshell'
$dataRoot = Get-FixedChildPath -BasePath $programDataRoot -ChildName 'Tshell'
$uiRoot = Get-FixedChildPath -BasePath $installRoot -ChildName 'ui'
$destinationBinary = Join-Path $installRoot $AgentFileName

$existingTask = Get-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -ErrorAction SilentlyContinue
if ($null -ne $existingTask) {
    Stop-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -Confirm:$false
}

Assert-NotReparsePoint -Path $installRoot -RequireDirectory
Assert-NotReparsePoint -Path $destinationBinary
Remove-FixedTree -Path $uiRoot -ExpectedPath (
    Get-FixedChildPath -BasePath $installRoot -ChildName 'ui'
)
Remove-Item -LiteralPath $destinationBinary -Force -ErrorAction SilentlyContinue

if (Test-Path -LiteralPath $installRoot -PathType Container) {
    $remainingInstallFile = Get-ChildItem -LiteralPath $installRoot -Force |
        Select-Object -First 1
    if ($null -eq $remainingInstallFile) {
        Remove-Item -LiteralPath $installRoot -Force
    }
    else {
        Write-Warning "Preserving non-empty install directory: $installRoot"
    }
}

if ($PurgeData) {
    Remove-FixedTree -Path $dataRoot -ExpectedPath (
        Get-FixedChildPath -BasePath $programDataRoot -ChildName 'Tshell'
    )
    Write-Host "Removed '$TaskName' and permanently purged '$dataRoot'."
}
else {
    Write-Host "Removed '$TaskName'. Private configuration, quarantine, and state were preserved at '$dataRoot'."
    Write-Host 'Run again with -PurgeData only if permanent deletion is intended.'
}
