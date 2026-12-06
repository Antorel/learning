[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$OutputPath,
    [string]$Since,
    [string]$Until,
    [switch]$Diagnostic
)

$ErrorActionPreference = 'Stop'

function Convert-CollectionTime([string]$Value, [string]$Name) {
    $time = [DateTimeOffset]::MinValue
    if ($Value -notmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$' -or
        -not [DateTimeOffset]::TryParse($Value, [Globalization.CultureInfo]::InvariantCulture,
            [Globalization.DateTimeStyles]::None, [ref]$time)) {
        throw "Параметр $Name требует дату ISO 8601 с часовым поясом."
    }
    return $time.UtcDateTime
}

$tempPath = $null
$writer = $null
$foundCount = 0
$count = 0
$published = $false
try {
    $end = if ($Until) { Convert-CollectionTime $Until '-Until' } else { [DateTime]::UtcNow }
    $start = if ($Since) { Convert-CollectionTime $Since '-Since' } else { $end.AddHours(-1) }
    if ($start -ge $end) { throw 'Начало периода должно предшествовать его окончанию.' }

    $destination = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
    if ([IO.File]::Exists($destination) -or [IO.Directory]::Exists($destination)) {
        throw 'Выходной путь уже существует. Укажите новый файл.'
    }
    $directory = [IO.Path]::GetDirectoryName($destination)
    [void][IO.Directory]::CreateDirectory($directory)
    $temporary = Join-Path $directory ([IO.Path]::GetRandomFileName())
    $stream = [IO.FileStream]::new($temporary, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
    $tempPath = $temporary
    $writer = [IO.StreamWriter]::new($stream, [Text.UTF8Encoding]::new($false))
    $writer.NewLine = "`n"
    # FilterHashtable can parse a UTC DateTime back as local time.
    # Use explicit UTC SystemTime bounds in the native Event Log query.
    $startUtc = $start.ToString('o', [Globalization.CultureInfo]::InvariantCulture)
    $endUtc = $end.ToString('o', [Globalization.CultureInfo]::InvariantCulture)
    $xpath = "*[System[(EventID=4624 or EventID=4625) and TimeCreated[@SystemTime >= '$startUtc' and @SystemTime < '$endUtc']]]"
    if ($Diagnostic) {
        Write-Verbose -Verbose "Security UTC [$startUtc, $endUtc) · $($PSVersionTable.PSEdition) $($PSVersionTable.PSVersion)"
        Write-Verbose -Verbose "XPath: $xpath"
    }
    try {
        Get-WinEvent -LogName Security -FilterXPath $xpath -Oldest -ErrorAction Stop | ForEach-Object {
            $foundCount++
            [xml]$eventXml = $_.ToXml()
            $system = $eventXml.Event.System
            $timestamp = $system.TimeCreated.GetAttribute('SystemTime')
            $eventTime = Convert-CollectionTime $timestamp 'SystemTime'
            if ($eventTime -ge $start -and $eventTime -lt $end) {
                $record = [ordered]@{
                    event_id = [int]$system.EventID
                    record_id = [long]$system.EventRecordID
                    timestamp = $eventTime.ToString('o', [Globalization.CultureInfo]::InvariantCulture)
                    hostname = [string]$system.Computer
                }
                foreach ($field in $eventXml.Event.EventData.Data) {
                    switch ($field.GetAttribute('Name')) {
                        'TargetUserName' { $record['username'] = $field.InnerText }
                        'IpAddress' {
                            if ($field.InnerText -and $field.InnerText -ne '-') {
                                $record['source_ip'] = $field.InnerText
                            }
                        }
                        'LogonType' { $record['logon_type'] = $field.InnerText }
                    }
                }
                $writer.WriteLine(($record | ConvertTo-Json -Compress))
                $count++
            }
        }
    } catch {
        if ($_.FullyQualifiedErrorId -match '^NoMatchingEventsFound(?:,|$)') {
            if ($Diagnostic) { Write-Verbose -Verbose "Get-WinEvent: $($_.FullyQualifiedErrorId)" }
        } else {
            if ($Diagnostic) {
                Write-Verbose -Verbose "ErrorId: $($_.FullyQualifiedErrorId)"
                Write-Verbose -Verbose "Stack: $($_.ScriptStackTrace)"
                for ($detail = $_.Exception; $null -ne $detail; $detail = $detail.InnerException) {
                    Write-Verbose -Verbose "$($detail.GetType().FullName) (HRESULT $($detail.HResult)): $($detail.Message)"
                }
            }
            $failure = $_.Exception
            $denied = $_.CategoryInfo.Category -eq 'PermissionDenied'
            while ($null -ne $failure -and -not $denied) {
                $denied = $failure -is [UnauthorizedAccessException] -or
                    $failure.HResult -eq -2147024891
                $failure = $failure.InnerException
            }
            if ($denied) { throw 'Нет доступа на чтение Windows Security. Используйте PowerShell с уже предоставленными правами чтения журнала.' }
            throw 'Не удалось прочитать или разобрать записи Windows Security. Проверьте доступ к журналу и период сбора.'
        }
    }
    $writer.Dispose()
    $writer = $null
    [IO.File]::Move($tempPath, $destination)
    $tempPath = $null
    $published = $true
    if ($count -eq 0) {
        Write-Output 'За указанный период события 4624 и 4625 отсутствуют. Создан пустой JSONL.'
    } else {
        Write-Output "Экспортировано событий Windows Security: $count."
    }
} catch {
    if ($Diagnostic) {
        Write-Verbose -Verbose "Collector: $($_.FullyQualifiedErrorId) · $($_.Exception.GetType().FullName) · $($_.ScriptStackTrace)"
    }
    [Console]::Error.WriteLine("Ошибка сбора Windows Security: $($_.Exception.Message)")
    exit 1
} finally {
    if ($null -ne $writer) { $writer.Dispose() }
    if ($null -ne $tempPath) { [IO.File]::Delete($tempPath) }
    if ($Diagnostic) {
        Write-Verbose -Verbose "Found=$foundCount Exported=$count Published=$published"
    }
}
