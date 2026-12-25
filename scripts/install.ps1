#Requires -Version 5.1
<#
.SYNOPSIS
Install qq for the current user, or verify or remove an installation.
.EXAMPLE
.\install.ps1 -ModifyPath
.EXAMPLE
.\install.ps1 -Prefix "$HOME\.qq" -Json
#>
[CmdletBinding(DefaultParameterSetName='Install')]
param(
    [ValidateNotNullOrEmpty()][string]$Prefix = (Join-Path $HOME '.qq'),
    [Parameter(ParameterSetName='Install')][switch]$Update,
    [Parameter(ParameterSetName='Install')][ValidatePattern('\A[0-9]+\.[0-9]+\.[0-9]+\z')][string]$Version,
    [Parameter(ParameterSetName='Check',Mandatory)][switch]$Check,
    [Parameter(ParameterSetName='Uninstall',Mandatory)][switch]$Uninstall,
    [switch]$ModifyPath,
    [switch]$Json,
    [switch]$Quiet
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$result = [ordered]@{ ok = $true; changed = $false }
if ($Json) { $Quiet = $true }
trap {
    if ($Json) { Write-Output '{"ok":false,"err":"install_failed"}' }
    throw $_
}
$updater = $MyInvocation.MyCommand.Name -eq 'qqup.ps1'
$bundle = Split-Path -Parent $PSScriptRoot
if ($updater -and !$PSBoundParameters.ContainsKey('Prefix')) {
    $Prefix = if ((Split-Path -Leaf $bundle) -match '^\.sdk-[a-f0-9]{32}$') { Split-Path -Parent $bundle } else { $bundle }
}
$docs = 'ai.txt','llms.txt','SPEC.md','STABILITY.md','LICENSE','skills/qq/SKILL.md'
function Write-Note([string]$Message) { if (!$Quiet) { Write-Host $Message } }

function Invoke-HttpsDownload([string]$Uri, [string]$OutFile) {
    $proto = [Net.SecurityProtocolType]::Tls12
    if ([Enum]::GetNames([Net.SecurityProtocolType]) -contains 'Tls13') { $proto = $proto -bor [Net.SecurityProtocolType]::Tls13 }
    [Net.ServicePointManager]::SecurityProtocol = $proto
    $cur = [Uri]$Uri
    for ($hop = 0; $hop -lt 6; $hop++) {
        if ($cur.Scheme -cne 'https') { throw "Refusing non-HTTPS URL: $cur" }
        $req = [Net.HttpWebRequest]::Create($cur)
        $req.AllowAutoRedirect = $false
        $req.UserAgent = 'qq-installer'
        $resp = $req.GetResponse()
        try {
            $code = [int]$resp.StatusCode
            if ($code -in 301,302,303,307,308) {
                $loc = $resp.Headers['Location']
                if (!$loc) { throw 'Redirect missing Location header' }
                $cur = [Uri]::new($cur, $loc)
                continue
            }
            if ($code -lt 200 -or $code -ge 300) { throw "HTTP $code downloading $cur" }
            $in = $resp.GetResponseStream()
            $out = [IO.File]::Open($OutFile, 'Create', 'Write', 'None')
            try { $in.CopyTo($out) } finally { $out.Dispose(); $in.Dispose() }
            return
        } finally { $resp.Dispose() }
    }
    throw 'Too many redirects'
}

function Expand-VerifiedZip([string]$ZipPath, [string]$ExpectedSha, [string]$TopName, [string]$DestDir) {
    Add-Type -AssemblyName System.IO.Compression
    $fs = [IO.File]::Open($ZipPath, 'Open', 'Read', 'None')
    try {
        $alg = [Security.Cryptography.SHA256]::Create()
        try { $actual = ([BitConverter]::ToString($alg.ComputeHash($fs))).Replace('-','').ToLowerInvariant() }
        finally { $alg.Dispose() }
        if ($actual -cne $ExpectedSha) { throw 'Archive checksum mismatch' }
        $fs.Position = 0
        [void][IO.Directory]::CreateDirectory($DestDir)
        $rootFull = [IO.Path]::GetFullPath((Join-Path $DestDir $TopName))
        if (!$rootFull.EndsWith('\')) { $rootFull += '\' }
        $zip = [IO.Compression.ZipArchive]::new($fs, [IO.Compression.ZipArchiveMode]::Read, $true)
        try {
            foreach ($entry in $zip.Entries) {
                if ($entry.FullName.Contains('..') -or $entry.FullName.StartsWith('/') -or $entry.FullName.StartsWith('\')) { throw "Unsafe archive entry: $($entry.FullName)" }
                $dest = [IO.Path]::GetFullPath((Join-Path $DestDir $entry.FullName))
                if (!$dest.StartsWith($rootFull, [StringComparison]::OrdinalIgnoreCase)) { throw "Archive entry outside root: $($entry.FullName)" }
                if ($entry.FullName.EndsWith('/') -or $entry.FullName.EndsWith('\')) { [void][IO.Directory]::CreateDirectory($dest); continue }
                $parent = [IO.Path]::GetDirectoryName($dest)
                if ($parent) { [void][IO.Directory]::CreateDirectory($parent) }
                $es = $entry.Open()
                $os = [IO.File]::Open($dest, 'CreateNew', 'Write', 'None')
                try { $es.CopyTo($os) } finally { $os.Dispose(); $es.Dispose() }
            }
        } finally { $zip.Dispose() }
    } finally { $fs.Dispose() }
}

function Get-ActiveSdk {
    $link = Get-Item -LiteralPath $bin -Force -ErrorAction SilentlyContinue
    if (!$link) { return }
    if ($link.LinkType -ne 'Junction') { throw "Refusing to replace $bin" }
    $target = [IO.Path]::GetFullPath(@($link.Target)[0])
    $dir = Split-Path -Parent $target
    # Expand 8.3 names on both sides without changing the spelling in PATH.
    if ((Split-Path -Parent $dir) -ne [IO.Path]::GetFullPath($Prefix) -or (Split-Path -Leaf $dir) -notmatch '^\.sdk-[a-f0-9]{32}$' -or
        (Split-Path -Leaf $target) -ne 'bin') { throw "Unmanaged qq directory at $target" }
    foreach ($path in $dir,$target,"$dir/.qq-installed") {
        if ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "Unexpected link at $path"
        }
    }
    if (![IO.File]::Exists("$dir/.qq-installed")) { throw 'No installation marker' }
    return $dir
}

function Test-Sdk([string]$Dir) {
    if (!$Dir) { throw "qq is not installed in $Prefix" }
    foreach ($path in $docs + @('bin/qq.exe','bin/qqup.ps1','std/math.qq')) {
        if (![IO.File]::Exists("$Dir/$path")) { throw "Missing $path" }
    }
    $saved = $env:QQ_STD
    try {
        $env:QQ_STD = $null
        $ver = & "$Dir/bin/qq.exe" --version
        if ($LASTEXITCODE -ne 0 -or ($ver -isnot [string]) -or $ver -cnotmatch '\Aqq [0-9]+\.[0-9]+\.[0-9]+\z') { throw 'Cannot run qq' }
        $probe = & "$Dir/bin/qq.exe" find 'parse decimal' --json
        if ($LASTEXITCODE -ne 0 -or ($probe -join '') -notmatch 'parse_f64') { throw 'Cannot find the standard library' }
        $null = & "$Dir/bin/qq.exe" check --no-cache "$Dir/std/fs.qq"
        if ($LASTEXITCODE -ne 0) { throw 'Cannot check the installed standard library' }
        $result.version = $ver.Substring(3)
        return $ver
    } finally { $env:QQ_STD = $saved }
}

function Set-UserPath([string]$Dir) {
    $mark = "$Dir/.qq-path"
    if ($Uninstall -and ![IO.File]::Exists($mark)) { return }
    # Keep %USERPROFILE% and other references intact, including the registry value type.
    $key = Get-Item -LiteralPath 'HKCU:\Environment'
    $raw = $key.GetValue('Path',$null,'DoNotExpandEnvironmentNames')
    $kind = if ($null -eq $raw) { 'ExpandString' } else { $key.GetValueKind('Path') }
    $paths = [Collections.ArrayList]::new()
    if ($raw) { $paths.AddRange($raw.Split(';')) }
    if ($Uninstall) {
        if (!$paths.Contains($bin)) { return }
        $paths.Remove($bin)
    } else {
        foreach ($p in $paths) {
            if ([Environment]::ExpandEnvironmentVariables($p).TrimEnd('\') -eq $bin) { return }
        }
        $paths.Insert(0,$bin)
    }
    if (!$paths.Count -and [IO.File]::ReadAllText($mark) -ne 'empty') {
        [Environment]::SetEnvironmentVariable('Path',$null,'User')
    } else {
        if (!('Qq.Notify' -as [type])) {
            Add-Type -Namespace Qq -Name Notify -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("user32.dll", CharSet=System.Runtime.InteropServices.CharSet.Unicode)]
public static extern IntPtr SendMessageTimeout(IntPtr window, uint message, UIntPtr param, string name, uint flags, uint ms, IntPtr result);
'@
        }
        [Microsoft.Win32.Registry]::SetValue($key.Name,'Path',($paths -join ';'),$kind)
        # Notify Explorer of WM_SETTINGCHANGE, just as SetEnvironmentVariable does.
        [void][Qq.Notify]::SendMessageTimeout(0xffff,0x1a,[UIntPtr]::Zero,'Environment',2,1000,[IntPtr]::Zero)
    }
    if (!$Uninstall) {
        $initial = if ($raw -ceq '') { 'empty' } else { '' }
        [IO.File]::WriteAllText($mark,$initial)
    }
    $result.changed = $true
    Write-Note 'User PATH updated. Open a new terminal to pick up the change.'
}

function Remove-OldSdk([string]$Dir) {
    try { [IO.Directory]::Delete($Dir, $true); $result.changed = $true; return }
    catch [IO.IOException], [UnauthorizedAccessException] {
        # A running qq update owns the old executable until this script exits.
        if (![IO.File]::Exists("$Dir/bin/qq.exe")) { throw }
    }
    $env:QQ_RETIRED_SDK = $Dir
    try {
        $finish = {
            for ($i=0; $i -lt 50; $i++) {
                Start-Sleep -Milliseconds 100
                try { [IO.Directory]::Delete($env:QQ_RETIRED_SDK,$true); exit } catch {}
            }
            $it = Get-Item -LiteralPath $env:QQ_RETIRED_SDK -Force -ErrorAction SilentlyContinue
            if ($it -and !($it.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                $m = Join-Path $env:QQ_RETIRED_SDK '.qq-retired'
                if (![IO.File]::Exists($m)) { [IO.File]::Open($m,'CreateNew','Write','None').Dispose() }
            }
            [Console]::Error.WriteLine('qq: Close running qq processes and retry cleanup by running the installer again.')
        }
        $psExe = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
        Start-Process $psExe -NoNewWindow -ArgumentList '-NoProfile','-NonInteractive','-Command',$finish
    } finally { Remove-Item Env:QQ_RETIRED_SDK }
}

function Install-Sdk {
    $old = Get-ActiveSdk
    # An editor can keep the previous executable open beyond the cleanup window.
    if (!$Check) {
        foreach ($dir in Get-ChildItem -LiteralPath $Prefix -Directory -Filter '.sdk-*' -Force) {
            if ($dir.Name -notmatch '^\.sdk-[a-f0-9]{32}$' -or $dir.FullName -eq $old -or ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint)) { continue }
            if ([IO.File]::Exists("$($dir.FullName)/.qq-retired")) { Remove-OldSdk $dir.FullName }
        }
    }
    if ($Uninstall) {
        if ($old) {
            if ($ModifyPath) { Set-UserPath $old }
            [IO.Directory]::Delete($bin)
            Remove-OldSdk $old
            $result.changed = $true
            Write-Note "Removed qq from $Prefix"
        }
        return
    }
    if ($Check -and !$updater) {
        $ver = Test-Sdk $old
        Write-Note "OK: $ver at $Prefix"
        return
    }

    $sha = 'local'
    $source = $bundle
    if ($updater -or $Update -or $Version -or (Split-Path -Leaf $PSScriptRoot) -ne 'scripts' -or
        ![IO.File]::Exists("$bundle/bin/qq.exe")) {
        $url = 'https://github.com/qq-core/qq/releases'
        $asset = if ($Version) { "download/v$Version" } else { 'latest/download' }
        Invoke-HttpsDownload "$url/$asset/SHA256SUMS.txt" "$work/sums"
        $pattern = '^([0-9a-f]{64}) +qq-v([0-9]+\.[0-9]+\.[0-9]+)-x86_64-windows\.zip$'
        $rows = @(Get-Content -LiteralPath "$work/sums" | Where-Object { $_ -cmatch $pattern })
        if ($rows.Count -ne 1 -or $rows[0] -cnotmatch $pattern) { throw 'Expected one Windows x64 archive' }
        $sha = $Matches[1]
        $tag = $Matches[2]
        if ($Version -and $Version -ne $tag) { throw 'Release tag mismatch' }
        if ($Check) {
            $ver = Test-Sdk $old
            $result.available = $tag
            Write-Note "Installed: $ver"
            Write-Note "Available: qq $tag"
            return
        }
        $Version = $tag
        if ($old -and [IO.File]::ReadAllText("$old/.qq-installed") -eq $sha) {
            $ver = Test-Sdk $old
            if ($ver -ne "qq $tag") { throw 'Installed version mismatch' }
            Write-Note "$ver is already installed"
            if ($ModifyPath) { Set-UserPath $old }
            return
        }
        $name = "qq-v$tag-x86_64-windows"
        Write-Note "Downloading qq $tag (Windows x64)"
        Invoke-HttpsDownload "$url/download/v$tag/$name.zip" "$work/qq.zip"
        Expand-VerifiedZip "$work/qq.zip" $sha $name "$work/extract"
        $source = "$work/extract/$name"
    }

    $stage = Join-Path $Prefix ('.sdk-' + [guid]::NewGuid().ToString('N'))
    try {
        if ($source -eq $bundle) {
            foreach ($folder in 'bin','skills/qq') { [void][IO.Directory]::CreateDirectory("$stage/$folder") }
            foreach ($file in $docs + 'bin/qq.exe') { [IO.File]::Copy("$source/$file","$stage/$file") }
            Copy-Item -LiteralPath "$source/std" -Destination "$stage/std" -Recurse
            [IO.File]::Copy("$source/scripts/install.ps1","$stage/bin/qqup.ps1")
        } else {
            [IO.Directory]::Move($source,$stage)
            [IO.File]::Move("$stage/scripts/install.ps1","$stage/bin/qqup.ps1")
            [IO.Directory]::Delete("$stage/scripts")
        }
        [IO.File]::WriteAllText("$stage/.qq-installed",$sha)
        if ($old -and [IO.File]::Exists("$old/.qq-path")) { [IO.File]::Copy("$old/.qq-path","$stage/.qq-path") }
        $ver = Test-Sdk $stage
        if ($Version -and $ver -ne "qq $Version") { throw "Expected qq $Version, found $ver" }
        # A directory junction works without admin rights or Developer Mode.
        $next = Join-Path $work 'next'
        $last = Join-Path $work 'last'
        [void](New-Item -ItemType Junction -Path $next -Target (Join-Path $stage 'bin'))
        if ($old) { [IO.Directory]::Move($bin,$last) }
        try { [IO.Directory]::Move($next,$bin) }
        catch {
            if ($old) { [IO.Directory]::Move($last,$bin) }
            throw
        }
        $active = $stage
        $stage = $null
        $result.changed = $true
        if ($old) {
            [IO.Directory]::Delete($last)
            Remove-OldSdk $old
        }
    } finally {
        if ($stage -and [IO.Directory]::Exists($stage)) { [IO.Directory]::Delete($stage,$true) }
    }
    Write-Note "Installed $ver in $Prefix"
    if ($ModifyPath) { Set-UserPath $active }
    else { Write-Note "Run $bin\qq.exe or use -ModifyPath to add it to your user PATH." }
}

if ($env:OS -ne 'Windows_NT' -or ![Environment]::Is64BitOperatingSystem) { throw 'Requires 64-bit Windows' }
$provider = $null; $drive = $null
$Prefix = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Prefix, [ref]$provider, [ref]$drive)
if ($null -eq $provider -or $provider.Name -cne 'FileSystem' -or $Prefix.StartsWith('\\') -or
    $Prefix -eq [IO.Path]::GetPathRoot($Prefix) -or $Prefix.TrimEnd('\') -eq $HOME -or
    $Prefix.IndexOfAny(@(';', '%', "`r", "`n")) -ge 0) {
    throw 'Choose a dedicated local directory, such as ~/.qq'
}
$Prefix = $Prefix.TrimEnd('\')
$bin = Join-Path $Prefix 'bin'
$existing = Get-Item -LiteralPath $Prefix -Force -ErrorAction SilentlyContinue
if ($existing -and ($existing.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unexpected prefix link' }
if (!$Check -and !$Uninstall) { [void][IO.Directory]::CreateDirectory($Prefix) }
if (![IO.Directory]::Exists($Prefix)) {
    if ($Uninstall) {
        if ($Json) { $result | ConvertTo-Json -Compress }
        return
    }
    throw "No installation at $Prefix"
}
if ((Get-Item -LiteralPath $Prefix -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected prefix link' }
$lockPath = Join-Path $Prefix '.qq-install'
$lock = [IO.File]::Open($lockPath,'CreateNew','Write','None')
$work = Join-Path $Prefix ('.tmp-' + [guid]::NewGuid().ToString('N'))
try {
    [void][IO.Directory]::CreateDirectory($work)
    Install-Sdk
} finally {
    $lock.Dispose()
    [IO.File]::Delete($lockPath)
    if ([IO.Directory]::Exists($work)) { [IO.Directory]::Delete($work,$true) }
    if ($Uninstall -and $result.changed -and ![IO.Directory]::GetFileSystemEntries($Prefix).Length) { [IO.Directory]::Delete($Prefix) }
}
if ($Json) { $result | ConvertTo-Json -Compress }
