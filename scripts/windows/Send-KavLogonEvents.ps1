[CmdletBinding()]
param(
    [Parameter(Mandatory)][uri]$Server,
    [Parameter(Mandatory)][string]$KeyFile,
    [Parameter(Mandatory)][string]$CheckpointFile,
    [ValidateSet('ForwardedEvents', 'Security')][string]$LogName = 'ForwardedEvents',
    [ValidateRange(1, 90)][int]$InitialDays = 1,
    [ValidateRange(1, 168)][int]$OverlapHours = 2
)
$ErrorActionPreference = 'Stop'
if (-not $Server.IsAbsoluteUri -or $Server.Scheme -ne 'https' -or
    $Server.UserInfo -or $Server.Query -or $Server.Fragment) {
    throw 'Укажите HTTPS-адрес KAV Checker без учётных данных или параметров.'
}

$storedKey = Import-Clixml -LiteralPath $KeyFile
if ($storedKey -isnot [securestring]) { throw 'Файл ключа должен содержать SecureString.' }
$credential = [pscredential]::new('Windows Event Collector', $storedKey)
$headers = @{ 'X-Kav-Logon-Key' = $credential.GetNetworkCredential().Password }
$endpoint = $Server.AbsoluteUri.TrimEnd('/') + '/api/v1/adaudit/logons/collect'
$end = [DateTimeOffset]::UtcNow
$start = $end.AddDays(-$InitialDays)
if (Test-Path -LiteralPath $CheckpointFile) {
    $checkpoint = [DateTimeOffset]::Parse(
        (Get-Content -LiteralPath $CheckpointFile -Raw).Trim(), [Globalization.CultureInfo]::InvariantCulture)
    if ($checkpoint -gt $end) { throw 'Время контрольной точки позже текущего времени.' }
    $start = $checkpoint.ToUniversalTime().AddHours(-$OverlapHours)
    if ($start -lt $end.AddDays(-90)) { $start = $end.AddDays(-90) }
}
$lower = $start.UtcDateTime.ToString('o')
$upper = $end.UtcDateTime.ToString('o')
$xpath = "*[System[(EventID=4624) and TimeCreated[@SystemTime >= '$lower' and @SystemTime < '$upper']]]"
$query = [System.Diagnostics.Eventing.Reader.EventLogQuery]::new(
    $LogName, [System.Diagnostics.Eventing.Reader.PathType]::LogName, $xpath)
$reader = [System.Diagnostics.Eventing.Reader.EventLogReader]::new($query)
$events = [System.Collections.Generic.List[string]]::new()
$encoding = [Text.UTF8Encoding]::new($false)
$bytes = 17
$added = 0

function Send-Events([System.Collections.Generic.List[string]]$Batch) {
    $body = $encoding.GetBytes('<Events>' + ($Batch -join '') + '</Events>')
    $result = Invoke-RestMethod -Method Post -Uri $endpoint -Headers $headers -Body $body `
        -ContentType 'application/xml; charset=utf-8' -MaximumRedirection 0 -TimeoutSec 120 -UseBasicParsing
    if ($result.events -ne $Batch.Count -or $null -eq $result.added) {
        throw 'KAV Checker не подтвердил приём пакета целиком.'
    }
    return [int]$result.added
}

try {
    while ($null -ne ($entry = $reader.ReadEvent())) {
        try { $xml = $entry.ToXml() } finally { $entry.Dispose() }
        $size = $encoding.GetByteCount($xml)
        if ($size + 17 -gt 4MB) { throw 'Одно событие превышает лимит размера пакета.' }
        if ($bytes + $size -gt 4MB) {
            $added += Send-Events $events
            $events.Clear()
            $bytes = 17
        }
        $events.Add($xml)
        $bytes += $size
    }
    if ($events.Count) { $added += Send-Events $events }
}
finally {
    $reader.Dispose()
    $headers.Clear()
}

$absolute = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($CheckpointFile)
$temp = $absolute + '.' + [Guid]::NewGuid().ToString('N') + '.tmp'
try {
    [IO.File]::WriteAllText($temp, $end.ToString('o'), $encoding)
    if ([IO.File]::Exists($absolute)) { [IO.File]::Replace($temp, $absolute, [NullString]::Value) }
    else { [IO.File]::Move($temp, $absolute) }
}
finally {
    if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) }
}
Write-Output "Сохранено событий: $added"
