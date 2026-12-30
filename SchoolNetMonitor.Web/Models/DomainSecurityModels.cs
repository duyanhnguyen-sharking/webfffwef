namespace SchoolNetMonitor.Web.Models;

public class DomainAuditRecord
{
    public int Id { get; set; }
    public string Domain { get; set; } = string.Empty;
    public DateTime AuditedAtUtc { get; set; } = DateTime.UtcNow;
    public string AuditedAtVn { get; set; } = string.Empty;
    public int OverallScore { get; set; }
    public string Grade { get; set; } = "C";
    public string SpfStatus { get; set; } = "Unknown";
    public string DmarcStatus { get; set; } = "Unknown";
    public string DkimStatus { get; set; } = "Unknown";
    public string CaaStatus { get; set; } = "Unknown";
    public string DnsConsistencyStatus { get; set; } = "Unknown";
    public bool NxDomainHijackDetected { get; set; }
    public string ReportJson { get; set; } = string.Empty;
}

public class DomainSecurityCheckItem
{
    public string Code { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string Status { get; set; } = "Unknown"; // Pass, Warn, Fail, Error
    public int ScoreAwarded { get; set; }
    public int MaxScore { get; set; }
    public string RawRecord { get; set; } = string.Empty;
    public string Analysis { get; set; } = string.Empty;
    public string Recommendation { get; set; } = string.Empty;
}

public class DnsResolverComparison
{
    public string Label { get; set; } = string.Empty;
    public string ServerIp { get; set; } = string.Empty;
    public bool Success { get; set; }
    public double LatencyMs { get; set; }
    public string RCodeName { get; set; } = "-";
    public List<string> ARecords { get; set; } = new();
    public List<string> AaaaRecords { get; set; } = new();
    public string ErrorMessage { get; set; } = string.Empty;
}

public class DkimSelectorResult
{
    public string Selector { get; set; } = string.Empty;
    public string QueryHost { get; set; } = string.Empty;
    public bool Found { get; set; }
    public string RecordSnippet { get; set; } = string.Empty;
}

public class DomainSecurityReport
{
    public string Domain { get; set; } = string.Empty;
    public string AuditedAtVn { get; set; } = string.Empty;
    public long DurationMs { get; set; }
    public int OverallScore { get; set; }
    public string Grade { get; set; } = "C";
    public string OverallVerdict { get; set; } = string.Empty;
    public string ErrorMessage { get; set; } = string.Empty;

    public List<DomainSecurityCheckItem> Checks { get; set; } = new();
    public List<DnsResolverComparison> ResolverComparisons { get; set; } = new();
    public string DnsConsistencyStatus { get; set; } = "Unknown";
    public string DnsConsistencyDetail { get; set; } = string.Empty;

    public bool NxDomainHijackDetected { get; set; }
    public string NxDomainCheckHost { get; set; } = string.Empty;
    public string NxDomainDetail { get; set; } = string.Empty;

    public List<string> MxRecords { get; set; } = new();
    public List<string> NsRecords { get; set; } = new();
    public string SoaSummary { get; set; } = string.Empty;
    public List<string> CaaRecords { get; set; } = new();
    public List<string> AllTxtRecords { get; set; } = new();
    public List<DkimSelectorResult> DkimSelectors { get; set; } = new();
}

public class DomainSecurityPageViewModel
{
    public string TargetDomain { get; set; } = "hust.edu.vn";
    public string CustomDkimSelector { get; set; } = string.Empty;
    public bool SendTelegram { get; set; }
    public DomainSecurityReport? CurrentReport { get; set; }
    public int? LoadedRecordId { get; set; }
    public List<DomainAuditRecord> RecentHistory { get; set; } = new();
    public List<string> LocalDnsServers { get; set; } = new();
}
