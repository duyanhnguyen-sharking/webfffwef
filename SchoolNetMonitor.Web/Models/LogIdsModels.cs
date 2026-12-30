namespace SchoolNetMonitor.Web.Models;

public class IdsRuleDefinition
{
    public string RuleId { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string Category { get; set; } = string.Empty;
    public string Severity { get; set; } = "Warning";
    public string PatternDescription { get; set; } = string.Empty;
    public string Recommendation { get; set; } = string.Empty;
}

public class ParsedLogEntry
{
    public int LineNumber { get; set; }
    public string Format { get; set; } = "Unknown";
    public string TimestampText { get; set; } = "-";
    public DateTime? TimestampUtc { get; set; }
    public string SourceIp { get; set; } = "-";
    public string Method { get; set; } = "-";
    public string TargetUrl { get; set; } = string.Empty;
    public int? StatusCode { get; set; }
    public string ResultTag { get; set; } = string.Empty;
    public string UserAgent { get; set; } = string.Empty;
    public string ProxyHeaderInfo { get; set; } = string.Empty;
    public string SuricataSignature { get; set; } = string.Empty;
    public string SuricataCategory { get; set; } = string.Empty;
    public string SuricataSeverityText { get; set; } = string.Empty;
    public string RawLine { get; set; } = string.Empty;
}

public class LogIdsFinding
{
    public int LineNumber { get; set; }
    public string TimestampText { get; set; } = "-";
    public string LogFormat { get; set; } = string.Empty;
    public string SourceIp { get; set; } = "-";
    public string Method { get; set; } = "-";
    public string TargetUrl { get; set; } = string.Empty;
    public int? StatusCode { get; set; }
    public string RuleId { get; set; } = string.Empty;
    public string RuleName { get; set; } = string.Empty;
    public string Category { get; set; } = string.Empty;
    public string Severity { get; set; } = "Warning";
    public string Evidence { get; set; } = string.Empty;
    public string Recommendation { get; set; } = string.Empty;
}

public class RuleBreakdownItem
{
    public string RuleId { get; set; } = string.Empty;
    public string RuleName { get; set; } = string.Empty;
    public string Severity { get; set; } = "Warning";
    public int Count { get; set; }
}

public class IpSummaryItem
{
    public string IpAddress { get; set; } = string.Empty;
    public int TotalRequests { get; set; }
    public int SuspiciousCount { get; set; }
    public int Error4xx5xxCount { get; set; }
    public string TopRule { get; set; } = "-";
}

public class DiscoveredLogFile
{
    public string Label { get; set; } = string.Empty;
    public string FilePath { get; set; } = string.Empty;
    public long SizeBytes { get; set; }
    public string LastModifiedVn { get; set; } = string.Empty;
}

public class LogIdsAnalysisReport
{
    public string ReportId { get; set; } = Guid.NewGuid().ToString("N");
    public string SourceLabel { get; set; } = string.Empty;
    public string AnalyzedAtVn { get; set; } = string.Empty;
    public List<string> DetectedFormats { get; set; } = new();
    public int TotalLinesRead { get; set; }
    public int ParsedEntriesCount { get; set; }
    public int UniqueSourceIpsCount { get; set; }
    public int CleanEntriesCount { get; set; }
    public int SuspiciousEntriesCount { get; set; }
    public int CriticalFindingsCount { get; set; }
    public int WarningFindingsCount { get; set; }
    public int ProxyDeniedCount { get; set; }
    public int ProxyHeaderLeakCount { get; set; }
    public long AnalysisDurationMs { get; set; }
    public Dictionary<string, int> StatusBucketCounts { get; set; } = new();
    public List<RuleBreakdownItem> RuleBreakdown { get; set; } = new();
    public List<IpSummaryItem> TopOffenders { get; set; } = new();
    public List<LogIdsFinding> Findings { get; set; } = new();
    public string? ErrorMessage { get; set; }
}

public class LogIdsPageViewModel
{
    public string ActiveTab { get; set; } = "analyze";
    public string LocalLogPath { get; set; } = string.Empty;
    public bool SendTelegramOnAlert { get; set; }
    public List<DiscoveredLogFile> DiscoveredLogs { get; set; } = new();
    public List<IdsRuleDefinition> ActiveRules { get; set; } = new();
    public LogIdsAnalysisReport? Report { get; set; }
}
