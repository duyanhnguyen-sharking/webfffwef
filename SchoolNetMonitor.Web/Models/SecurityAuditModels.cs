namespace SchoolNetMonitor.Web.Models;

public class PortAuditItem
{
    public int Port { get; set; }
    public string ServiceName { get; set; } = string.Empty;
    public bool IsOpen { get; set; }
    public double LatencyMs { get; set; }
    public string Banner { get; set; } = string.Empty;
    public string RiskLevel { get; set; } = "An toàn";
    public string RiskNote { get; set; } = string.Empty;
}

public class PortAuditReport
{
    public string TargetHost { get; set; } = string.Empty;
    public string ScannedAtVn { get; set; } = string.Empty;
    public int OpenPortsCount { get; set; }
    public int HighRiskCount { get; set; }
    public string ErrorMessage { get; set; } = string.Empty;
    public List<PortAuditItem> Items { get; set; } = new();
}

public class HeaderLeakFinding
{
    public string HeaderName { get; set; } = string.Empty;
    public string Value { get; set; } = string.Empty;
    public string Category { get; set; } = string.Empty;
    public string RiskNote { get; set; } = string.Empty;
}

public class ProxyHttpAuditReport
{
    public string TargetUrl { get; set; } = string.Empty;
    public int StatusCode { get; set; }
    public double ResponseTimeMs { get; set; }
    public bool SystemProxyDetected { get; set; }
    public string SystemProxyUri { get; set; } = string.Empty;
    public bool ExplicitProxyRequested { get; set; }
    public string ExplicitProxyUri { get; set; } = string.Empty;
    public bool ExplicitProxyTcpReachable { get; set; }
    public double ExplicitProxyConnectMs { get; set; }
    public string ProxyPolicyAssessment { get; set; } = string.Empty;
    public List<string> ResolvedIps { get; set; } = new();
    public List<HeaderLeakFinding> LeakHeaders { get; set; } = new();
    public List<string> MissingSecurityHeaders { get; set; } = new();
    public Dictionary<string, string> AllResponseHeaders { get; set; } = new();

    public bool HasSsl { get; set; }
    public string SslSubject { get; set; } = string.Empty;
    public string SslIssuer { get; set; } = string.Empty;
    public string SslValidFromVn { get; set; } = string.Empty;
    public string SslValidToVn { get; set; } = string.Empty;
    public int SslDaysRemaining { get; set; }
    public bool HasSslPolicyError { get; set; }
    public string SslStatusText { get; set; } = string.Empty;
    public string ErrorMessage { get; set; } = string.Empty;
}

public class TracerouteHopItem
{
    public int HopNumber { get; set; }
    public string Address { get; set; } = "*";
    public string Hostname { get; set; } = string.Empty;
    public long? RoundtripMs { get; set; }
    public string Status { get; set; } = string.Empty;
}

public class TracerouteReport
{
    public string TargetHost { get; set; } = string.Empty;
    public string ResolvedIp { get; set; } = string.Empty;
    public string ErrorMessage { get; set; } = string.Empty;
    public List<TracerouteHopItem> Hops { get; set; } = new();
}

public class DnsLookupReport
{
    public string Domain { get; set; } = string.Empty;
    public string CanonicalName { get; set; } = string.Empty;
    public List<string> Addresses { get; set; } = new();
    public double LookupMs { get; set; }
    public string ErrorMessage { get; set; } = string.Empty;
}

public class SecurityAuditPageViewModel
{
    public string ActiveTab { get; set; } = "port";
    public string PortTargetHost { get; set; } = "192.168.1.1";
    public string ProxyTargetUrl { get; set; } = "https://google.com";
    public string ExplicitProxyAddress { get; set; } = string.Empty;
    public string TraceTargetHost { get; set; } = "8.8.8.8";
    public string DnsTargetDomain { get; set; } = "google.com";

    public List<NetworkNode> MonitoredNodes { get; set; } = new();
    public PortAuditReport? PortReport { get; set; }
    public ProxyHttpAuditReport? ProxyReport { get; set; }
    public TracerouteReport? TraceReport { get; set; }
    public DnsLookupReport? DnsReport { get; set; }
}
