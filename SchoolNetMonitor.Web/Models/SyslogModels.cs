namespace SchoolNetMonitor.Web.Models;

public class SyslogEvent
{
    public int Id { get; set; }
    public DateTime ReceivedAtUtc { get; set; } = DateTime.UtcNow;
    public string ReceivedAtVn { get; set; } = string.Empty;
    public string SourceIp { get; set; } = string.Empty;
    public int SourcePort { get; set; }
    public string Hostname { get; set; } = "-";
    public string AppName { get; set; } = "-";
    public int FacilityCode { get; set; } = 1;
    public string FacilityName { get; set; } = "user";
    public int SeverityCode { get; set; } = 6; // 0=Emergency .. 7=Debug
    public string SeverityName { get; set; } = "Info";
    public string Format { get; set; } = "RAW"; // RFC5424, RFC3164, RAW
    public string Message { get; set; } = string.Empty;
    public string RawPayload { get; set; } = string.Empty;
    public string IdsRuleId { get; set; } = string.Empty;
    public string IdsAlertTitle { get; set; } = string.Empty;
    public string IdsSeverity { get; set; } = string.Empty;
}

public class SyslogSettings
{
    public bool AutoStart { get; set; } = true;
    public int ListenPort { get; set; } = 5514;
    public bool AlertTelegramOnHighSeverity { get; set; } = true;
    public int AlertMinSeverityCode { get; set; } = 3; // <= 3 means Error, Critical, Alert, Emergency
    public int AlertCooldownSeconds { get; set; } = 30;
    public int MaxEventsPerIpPerMinute { get; set; } = 120;
    public bool EnableIpWhitelist { get; set; } = false;
    public string AllowedSourceIpsCsv { get; set; } = "127.0.0.1, 192.168.";
}

public class SyslogRuntimeStatus
{
    public bool IsListening { get; set; }
    public int ListenPort { get; set; }
    public string StartedAtVn { get; set; } = "-";
    public string LastError { get; set; } = string.Empty;
    public long TotalReceivedSession { get; set; }
    public long IdsMatchedSession { get; set; }
    public long DroppedRateLimitSession { get; set; }
    public long DroppedWhitelistSession { get; set; }
}

public class SyslogSeverityStat
{
    public int SeverityCode { get; set; }
    public string SeverityName { get; set; } = string.Empty;
    public int Count { get; set; }
}

public class SyslogPageViewModel
{
    public SyslogSettings Settings { get; set; } = new();
    public SyslogRuntimeStatus Runtime { get; set; } = new();
    public List<SyslogEvent> Events { get; set; } = new();
    public int TotalStoredCount { get; set; }
    public int HighSeverityCount { get; set; }
    public int IdsMatchedCount { get; set; }
    public int UniqueSourcesCount { get; set; }
    public string LocalLanIp { get; set; } = "127.0.0.1";
    public int? SeverityFilter { get; set; }
    public string SourceFilter { get; set; } = string.Empty;
    public bool IdsOnly { get; set; }
    public string SearchQuery { get; set; } = string.Empty;
    public List<string> KnownSources { get; set; } = new();
    public List<SyslogSeverityStat> SeverityBreakdown { get; set; } = new();
}
