namespace SchoolNetMonitor.Web.Models;

public class WatchdogPortTarget
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Name { get; set; } = string.Empty;
    public string HostAddress { get; set; } = string.Empty;
    public bool HasBaseline { get; set; }
    public List<int> BaselinePorts { get; set; } = new();
    public string AddedAtVn { get; set; } = string.Empty;
}

public class WatchdogSslTarget
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Name { get; set; } = string.Empty;
    public string Url { get; set; } = string.Empty;
    public string AddedAtVn { get; set; } = string.Empty;
}

public class WatchdogLanDeviceBaseline
{
    public string IpAddress { get; set; } = string.Empty;
    public string MacAddress { get; set; } = string.Empty;
    public string Hostname { get; set; } = string.Empty;
    public string Vendor { get; set; } = string.Empty;
    public bool IsRandomizedMac { get; set; }
    public bool IsGateway { get; set; }
    public string Notes { get; set; } = string.Empty;
    public string AddedAtVn { get; set; } = string.Empty;
}

public class WatchdogBannedMacItem
{
    public string MacAddress { get; set; } = string.Empty;
    public string LastSeenIp { get; set; } = string.Empty;
    public string Reason { get; set; } = string.Empty;
    public string BannedAtVn { get; set; } = string.Empty;
}

public class WatchdogLanFindingItem
{
    public string CategoryCode { get; set; } = "ROGUE_MAC"; // ARP_MITM | GATEWAY_MAC_CHANGED | MAC_CHANGED | BANNED_MAC | ROGUE_MAC
    public string IpAddress { get; set; } = string.Empty;
    public string MacAddress { get; set; } = string.Empty;
    public string ExpectedMac { get; set; } = string.Empty;
    public string Hostname { get; set; } = string.Empty;
    public string Vendor { get; set; } = string.Empty;
    public bool IsRandomizedMac { get; set; }
    public string RelatedIps { get; set; } = string.Empty;
    public string ChangeType { get; set; } = string.Empty;
    public string Severity { get; set; } = "Warning";
}

public class WatchdogLanCheckResult
{
    public string CheckedAtVn { get; set; } = "Chưa quét";
    public string LastFastArpCheckVn { get; set; } = "-";
    public string Status { get; set; } = "Chưa chốt Baseline";
    public string GatewayIp { get; set; } = "-";
    public string PinnedGatewayMac { get; set; } = "-";
    public string CurrentGatewayMac { get; set; } = "-";
    public string GatewayStatus { get; set; } = "Chưa khóa";
    public int BaselineCount { get; set; }
    public int CurrentDetectedCount { get; set; }
    public int RogueCount { get; set; }
    public int MacChangedCount { get; set; }
    public int DuplicateMacMitmCount { get; set; }
    public int BannedDetectedCount { get; set; }
    public int RandomizedMacCount { get; set; }
    public string Summary { get; set; } = string.Empty;
    public List<WatchdogLanFindingItem> Findings { get; set; } = new();
    public List<WatchdogLanDeviceBaseline> CurrentDevices { get; set; } = new();
}

public class SecurityWatchdogSettings
{
    public bool Enabled { get; set; } = true;
    public int CheckIntervalMinutes { get; set; } = 15;
    public int SslExpiryWarningDays { get; set; } = 14;
    public int AlertCooldownMinutes { get; set; } = 60;
    public bool NotifyTelegram { get; set; } = true;
    public bool MonitorLanDevices { get; set; } = true;
    public bool LanActivePingSweep { get; set; } = true;
    public bool EnableFastArpGuard { get; set; } = true;
    public int FastArpIntervalSeconds { get; set; } = 30;
    public bool IgnoreRandomizedMacAlerts { get; set; }
    public bool SyncAlertsToIncidents { get; set; } = true;
    public string PinnedGatewayIp { get; set; } = string.Empty;
    public string PinnedGatewayMac { get; set; } = string.Empty;
    public Dictionary<string, string> PinnedGatewayMacsByIp { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public List<WatchdogPortTarget> PortTargets { get; set; } = new();
    public List<WatchdogSslTarget> SslTargets { get; set; } = new();
    public List<WatchdogLanDeviceBaseline> LanBaselineDevices { get; set; } = new();
    public List<WatchdogBannedMacItem> BannedMacDevices { get; set; } = new();
}

public class WatchdogPortResult
{
    public string TargetId { get; set; } = string.Empty;
    public string TargetName { get; set; } = string.Empty;
    public string HostAddress { get; set; } = string.Empty;
    public string CheckedAtVn { get; set; } = string.Empty;
    public string Status { get; set; } = "Chưa quét";
    public List<int> OpenPorts { get; set; } = new();
    public List<int> NewlyOpenedPorts { get; set; } = new();
    public List<int> HighRiskOpenPorts { get; set; } = new();
    public string Summary { get; set; } = string.Empty;
}

public class WatchdogSslResult
{
    public string TargetId { get; set; } = string.Empty;
    public string TargetName { get; set; } = string.Empty;
    public string Url { get; set; } = string.Empty;
    public string CheckedAtVn { get; set; } = string.Empty;
    public string Status { get; set; } = "Chưa quét";
    public int StatusCode { get; set; }
    public double ResponseTimeMs { get; set; }
    public bool HasSsl { get; set; }
    public int SslDaysRemaining { get; set; }
    public string SslValidToVn { get; set; } = "-";
    public string SslIssuer { get; set; } = "-";
    public int LeakHeadersCount { get; set; }
    public int MissingSecurityHeadersCount { get; set; }
    public string Summary { get; set; } = string.Empty;
}

public class WatchdogEventItem
{
    public string TimestampVn { get; set; } = string.Empty;
    public string Category { get; set; } = string.Empty;
    public string Severity { get; set; } = "Info";
    public string TargetName { get; set; } = string.Empty;
    public string Title { get; set; } = string.Empty;
    public string Details { get; set; } = string.Empty;
    public bool TelegramSent { get; set; }
}

public class SecurityWatchdogState
{
    public DateTime? LastCheckedAtUtc { get; set; }
    public string LastCheckedAtVn { get; set; } = "Chưa chạy";
    public DateTime? LastFastArpCheckUtc { get; set; }
    public string LastRunTrigger { get; set; } = "-";
    public long LastRunDurationMs { get; set; }
    public int TotalRunsCount { get; set; }
    public List<WatchdogPortResult> PortResults { get; set; } = new();
    public List<WatchdogSslResult> SslResults { get; set; } = new();
    public WatchdogLanCheckResult? LanResult { get; set; }
    public List<WatchdogEventItem> Events { get; set; } = new();
}

public class SecurityWatchdogPageViewModel
{
    public SecurityWatchdogSettings Settings { get; set; } = new();
    public SecurityWatchdogState State { get; set; } = new();
    public List<NetworkNode> MonitoredNodes { get; set; } = new();
    public string NextCheckAtVn { get; set; } = "-";
}
