<#
.SYNOPSIS
  Собирает локальный снимок компонентов Windows для выбранной карточки инвентаризации.
.DESCRIPTION
  Чтение выполняется только на текущем компьютере. Для ролей и компонентов запустите
  64-разрядный Windows PowerShell с правами локального администратора. Частичный сбор
  сохраняет доступные наблюдения. Get-HotFix охватывает только обновления CBS/QFE.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][Guid]$AssetUid,
    [string]$OutFile = "kav-os-components.json"
)
$ErrorActionPreference = 'Stop'
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    throw 'На 64-разрядной Windows запустите 64-разрядный PowerShell.'
}
$rows = New-Object 'System.Collections.Generic.List[object]'
$sections = [ordered]@{ feature='unknown'; service='unknown'; os='unknown'; kb='unknown'; file='unknown' }
function Add-Observation($kind, $name, $state, $version='', $status='', $startType='') {
    $rows.Add([ordered]@{kind=$kind; name=[string]$name; state=$state; version=[string]$version; status=[string]$status; start_type=[string]$startType})
}
function Section-Failure($kind) {
    $sections[$kind] = if ($rows.Where({$_.kind -eq $kind -and $_.state -ne 'unknown'}).Count -gt 0) { 'partial' } else { 'unknown' }
    Write-Warning "Раздел $kind собран не полностью."
}
try {
    if (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue) {
        foreach ($f in Get-WindowsFeature) {
            $s = switch ([string]$f.InstallState) { Installed {'present'} Available {'absent'} Removed {'absent'} default {'unknown'} }
            Add-Observation feature $f.Name $s '' $f.InstallState
        }
    } else {
        foreach ($f in Get-WindowsOptionalFeature -Online) {
            $s = switch ([string]$f.State) { Enabled {'present'} Disabled {'absent'} DisabledWithPayloadRemoved {'absent'} default {'unknown'} }
            Add-Observation feature $f.FeatureName $s '' $f.State
        }
    }
    $sections.feature = 'ok'
} catch { Section-Failure feature }
try {
    $net = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full'
    if ($net.Install -eq 1) {
        Add-Observation feature '.NET Framework 4 Full' present $net.Version $(if ($net.Release) { "Release $($net.Release)" })
    } else { Add-Observation feature '.NET Framework 4 Full' unknown }
    if ($sections.feature -eq 'unknown') { $sections.feature='partial' }
} catch [System.Management.Automation.ItemNotFoundException] {
    Add-Observation feature '.NET Framework 4 Full' absent
    if ($sections.feature -eq 'unknown') { $sections.feature='partial' }
} catch { Add-Observation feature '.NET Framework 4 Full' unknown; $sections.feature='partial' }
try {
    foreach ($s in Get-CimInstance Win32_Service -Property Name,State,StartMode) {
        Add-Observation service $s.Name present '' $s.State $s.StartMode
    }
    $sections.service = 'ok'
} catch { Section-Failure service }
try {
    $os = Get-CimInstance Win32_OperatingSystem -Property Caption,Version
    $v = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $full = ''
    if ($null -ne $v.UBR -and ([version]$os.Version).Build -eq [int]$v.CurrentBuildNumber) {
        $full = "$($os.Version).$($v.UBR)"
    }
    Add-Observation os Windows present $full $os.Caption
    Add-Observation os Architecture present '' $env:PROCESSOR_ARCHITECTURE
    $sections.os = if ($full) { 'ok' } else { 'partial' }
} catch { Section-Failure os }
try {
    $ids = @(Get-HotFix | Select-Object -ExpandProperty HotFixID | Where-Object { $_ -match '^KB[0-9]+$' } | Sort-Object -Unique)
    foreach ($kb in $ids) { Add-Observation kb $kb present '' 'CBS/QFE' }
    $sections.kb = 'partial'
} catch { Section-Failure kb }
$sections.file='ok'
# Стандартные пути 32- и 64-разрядного CLR и копии .NET 4 в GAC.
$files = @(
    'Framework/v2.0.50727/System.Web.dll', 'Framework/v4.0.30319/System.Web.dll',
    'Framework64/v2.0.50727/System.Web.dll', 'Framework64/v4.0.30319/System.Web.dll',
    'assembly/GAC_32/System.Web/v4.0_4.0.0.0__b03f5f7f11d50a3a/System.Web.dll',
    'assembly/GAC_64/System.Web/v4.0_4.0.0.0__b03f5f7f11d50a3a/System.Web.dll'
)
foreach ($file in $files) {
    $path = Join-Path (Join-Path $env:SystemRoot 'Microsoft.NET') $file
    try {
        $v = (Get-Item -LiteralPath $path -ErrorAction Stop).VersionInfo
        $number = if ($v.FileVersion) { "$($v.FileMajorPart).$($v.FileMinorPart).$($v.FileBuildPart).$($v.FilePrivatePart)" } else { '' }
        Add-Observation file $file present $number
    } catch [System.Management.Automation.ItemNotFoundException] { Add-Observation file $file absent }
    catch { Add-Observation file $file unknown; $sections.file='partial' }
}
$snapshot = [ordered]@{format='kavcheck-windows/1'; asset_uid=$AssetUid.ToString(); computer=$env:COMPUTERNAME
    observed_at=[DateTime]::UtcNow.ToString('o'); sections=$sections; items=$rows}
$json = ConvertTo-Json -InputObject $snapshot -Depth 5
if ($rows.Count -gt 12000 -or [Text.Encoding]::UTF8.GetByteCount($json) -gt 4MB) { throw 'Снимок превышает допустимый размер.' }
[IO.File]::WriteAllText($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutFile), $json, (New-Object Text.UTF8Encoding($false)))
