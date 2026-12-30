namespace SchoolNetMonitor.Web.Models;

public class ProxyRuleItem
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..8];
    public string DomainPattern { get; set; } = string.Empty;
    public string Category { get; set; } = "Tùy chỉnh";
    public string Reason { get; set; } = string.Empty;
    public bool IsExamRule { get; set; }
    public bool Enabled { get; set; } = true;
    public string CreatedAtVn { get; set; } = string.Empty;
}

public class ProxyServerSettings
{
    public bool AutoStart { get; set; }
    public int ListenPort { get; set; } = 8888;
    public bool BindAllInterfaces { get; set; } = true;
    public bool ExamModeEnabled { get; set; }
    public bool EnableViaHeader { get; set; } = true;
    public bool EnableXForwardedFor { get; set; } = true;
    public bool AlertTelegramOnBlock { get; set; } = true;
    public int BlockAlertCooldownSeconds { get; set; } = 30;
    public List<ProxyRuleItem> Rules { get; set; } = new();
}

public class ProxyRequestLogItem
{
    public long Id { get; set; }
    public DateTime TimestampUtc { get; set; }
    public string TimestampVn { get; set; } = string.Empty;
    public string ClientIp { get; set; } = string.Empty;
    public string Method { get; set; } = string.Empty;
    public string Host { get; set; } = string.Empty;
    public int Port { get; set; }
    public string TargetUrl { get; set; } = string.Empty;
    public string Action { get; set; } = "ALLOW"; // ALLOW, BLOCK, ERROR
    public string SquidTag { get; set; } = "TCP_MISS";
    public int StatusCode { get; set; }
    public long BytesTransferred { get; set; }
    public long ElapsedMs { get; set; }
    public string RuleReason { get; set; } = string.Empty;
}

public class ProxyDomainStat
{
    public string Domain { get; set; } = string.Empty;
    public int TotalRequests { get; set; }
    public int BlockedRequests { get; set; }
    public long TotalBytes { get; set; }
}

public class ProxyClientStat
{
    public string ClientIp { get; set; } = string.Empty;
    public int TotalRequests { get; set; }
    public int BlockedRequests { get; set; }
    public long TotalBytes { get; set; }
}

public class ProxyRuntimeSnapshot
{
    public bool IsRunning { get; set; }
    public string ListenEndpoint { get; set; } = "-";
    public string StartedAtVn { get; set; } = "-";
    public string LastError { get; set; } = string.Empty;
    public int ActiveTunnels { get; set; }
    public long TotalRequests { get; set; }
    public long AllowedRequests { get; set; }
    public long BlockedRequests { get; set; }
    public long ErrorRequests { get; set; }
    public long TotalBytesTransferred { get; set; }
    public string SquidLogPath { get; set; } = string.Empty;
    public long SquidLogSizeBytes { get; set; }
    public List<ProxyDomainStat> TopDomains { get; set; } = new();
    public List<ProxyClientStat> TopClients { get; set; } = new();
    public List<ProxyRequestLogItem> RecentRequests { get; set; } = new();
}

public class ProxyServerPageViewModel
{
    public ProxyServerSettings Settings { get; set; } = new();
    public ProxyRuntimeSnapshot Runtime { get; set; } = new();
    public string LocalLanIp { get; set; } = "127.0.0.1";
    public string ActiveInterfaceName { get; set; } = "-";
    public int ActiveRuleCount { get; set; }
    public int ExamRuleCount { get; set; }
}
