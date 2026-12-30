namespace SchoolNetMonitor.Web.Models;

public class WifiActiveInterfaceInfo
{
    public bool IsConnected { get; set; }
    public string InterfaceName { get; set; } = "Wi-Fi";
    public string AdapterDescription { get; set; } = "-";
    public string State { get; set; } = "disconnected";
    public string Ssid { get; set; } = "-";
    public string Bssid { get; set; } = "-";
    public string Band { get; set; } = "-";
    public int Channel { get; set; }
    public string RadioType { get; set; } = "-";
    public string Authentication { get; set; } = "-";
    public string Cipher { get; set; } = "-";
    public int SignalPercent { get; set; }
    public int RssiDbm { get; set; }
    public int EffectiveRssiDbm => RssiDbm != 0 ? RssiDbm : (SignalPercent > 0 ? Math.Clamp((SignalPercent / 2) - 100, -98, -30) : -95);
    public double ReceiveRateMbps { get; set; }
    public double TransmitRateMbps { get; set; }
}

public class WifiAccessPointItem
{
    public string Ssid { get; set; } = string.Empty;
    public string DisplaySsid => IsHiddenSsid ? "(Mạng ẩn SSID)" : Ssid;
    public bool IsHiddenSsid { get; set; }
    public string Bssid { get; set; } = "-";
    public string Vendor { get; set; } = "Không rõ";
    public bool IsRandomizedBssid { get; set; }
    public int SignalPercent { get; set; }
    public int RssiDbm { get; set; }
    public int EffectiveRssiDbm => RssiDbm != 0 ? RssiDbm : (SignalPercent > 0 ? Math.Clamp((SignalPercent / 2) - 100, -98, -30) : -95);
    public string ProximityLabel { get; set; } = "-";
    public string RadioType { get; set; } = "-";
    public string Band { get; set; } = "-";
    public int Channel { get; set; }
    public string Authentication { get; set; } = "-";
    public string Encryption { get; set; } = "-";
    public bool IsOpenOrWeakSecurity { get; set; }
    public bool IsCurrentConnected { get; set; }
    public bool IsSuspectedHotspot { get; set; }
    public string HotspotReason { get; set; } = string.Empty;
}

public class WifiTrustedApItem
{
    public string Ssid { get; set; } = string.Empty;
    public string Bssid { get; set; } = "-";
    public string Authentication { get; set; } = "-";
    public string Band { get; set; } = "-";
    public int Channel { get; set; }
    public string Vendor { get; set; } = "-";
    public string ApprovedAtVn { get; set; } = string.Empty;
}

public class WifiFindingItem
{
    public string CategoryCode { get; set; } = "HOTSPOT_4G"; // EVIL_TWIN_DOWNGRADE, EVIL_TWIN_ROGUE_BSSID, EXAM_HOTSPOT_4G, HOTSPOT_4G, OPEN_WIFI, HIDDEN_STRONG_AP
    public string Severity { get; set; } = "Warning";        // Warning, Critical
    public string Ssid { get; set; } = string.Empty;
    public string Bssid { get; set; } = "-";
    public int SignalPercent { get; set; }
    public string BandChannel { get; set; } = "-";
    public string Authentication { get; set; } = "-";
    public string Vendor { get; set; } = "-";
    public string Title { get; set; } = string.Empty;
    public string Details { get; set; } = string.Empty;
}

public class WifiChannelStatItem
{
    public string Band { get; set; } = "5 GHz";
    public int Channel { get; set; }
    public int ApCount { get; set; }
    public int StrongApCount { get; set; }
    public int MaxSignalPercent { get; set; }
    public bool IsCurrentChannel { get; set; }
    public string CongestionLevel { get; set; } = "Thông thoáng";
    public string SampleSsids { get; set; } = string.Empty;
}

public class WifiRadarCheckResult
{
    public string CheckedAtVn { get; set; } = "-";
    public long ScanDurationMs { get; set; }
    public string Status { get; set; } = "OK"; // OK, Warning, Critical
    public bool ExamStrictActive { get; set; }
    public bool WlanAvailable { get; set; } = true;
    public int TotalVisibleAps { get; set; }
    public int EvilTwinCount { get; set; }
    public int HotspotCount { get; set; }
    public int OpenWeakApCount { get; set; }
    public string ChannelAdvice { get; set; } = "-";
    public string Summary { get; set; } = "Chưa thực hiện quét sóng Wi-Fi.";
    public WifiActiveInterfaceInfo ActiveInterface { get; set; } = new();
    public List<WifiAccessPointItem> AccessPoints { get; set; } = new();
    public List<WifiFindingItem> Findings { get; set; } = new();
    public List<WifiChannelStatItem> ChannelStats { get; set; } = new();
}

public class WifiRadarEventItem
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..8];
    public string TimestampVn { get; set; } = string.Empty;
    public string Category { get; set; } = "Radar Wi-Fi";
    public string Severity { get; set; } = "Info";
    public string Ssid { get; set; } = string.Empty;
    public string Bssid { get; set; } = "-";
    public string Title { get; set; } = string.Empty;
    public string Details { get; set; } = string.Empty;
    public bool TelegramSent { get; set; }
}

public class WifiRadarSettings
{
    public bool Enabled { get; set; } = true;
    public int PollIntervalSeconds { get; set; } = 90;
    public int HotspotSignalThresholdPercent { get; set; } = 70;
    public bool StrictExamHotspotMode { get; set; }
    public bool LinkWithProxyExamMode { get; set; } = true;
    public bool AlertOpenWifi { get; set; } = true;
    public bool NotifyTelegram { get; set; } = true;
    public bool SyncAlertsToIncidents { get; set; } = true;
    public int AlertCooldownMinutes { get; set; } = 5;
    public List<string> ProtectedSsids { get; set; } = new();
    public List<WifiTrustedApItem> TrustedAps { get; set; } = new();
}

public class WifiRadarState
{
    public DateTime? LastCheckedAtUtc { get; set; }
    public string LastCheckedAtVn { get; set; } = "Chưa quét";
    public long TotalScansCount { get; set; }
    public WifiRadarCheckResult LastResult { get; set; } = new();
    public List<WifiRadarEventItem> Events { get; set; } = new();
}
