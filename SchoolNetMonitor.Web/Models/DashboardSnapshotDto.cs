namespace SchoolNetMonitor.Web.Models;

public class DashboardSnapshotDto
{
    public string UpdatedAtVn { get; set; } = string.Empty;
    public bool AutoScanEnabled { get; set; }
    public int ScanIntervalSeconds { get; set; } = 10;
    public int TotalNodes { get; set; }
    public int OnlineNodes { get; set; }
    public int WarningNodes { get; set; }
    public int OfflineNodes { get; set; }
    public int ActiveAlertsCount { get; set; }
    public int ActiveMaintenanceCount { get; set; }
    public string ActiveMaintenanceSummary { get; set; } = string.Empty;
    public double AverageLatencyMs { get; set; }

    public int RiskScore { get; set; }
    public string RiskLevel { get; set; } = "An toàn";
    public int SecurityRiskBonus { get; set; }
    public string ArpGuardStatus { get; set; } = "An toàn";
    public string UsbGuardStatus { get; set; } = "An toàn";
    public string WifiRadarStatus { get; set; } = "An toàn";
    public double ProcessCpuPercent { get; set; }
    public double ProcessMemoryMb { get; set; }
    public double LastCycleMs { get; set; }

    public string ActiveInterfaceName { get; set; } = string.Empty;
    public string LocalIpAddress { get; set; } = string.Empty;
    public string GatewayIp { get; set; } = string.Empty;
    public double DownloadKBps { get; set; }
    public double UploadKBps { get; set; }
    public int ActiveTcpConnections { get; set; }

    public List<ZoneSummaryDto> Zones { get; set; } = new();
    public List<NodeSummaryDto> Nodes { get; set; } = new();
    public List<AlertSummaryDto> RecentAlerts { get; set; } = new();
    public List<RemotePeerSummary> TopRemotePeers { get; set; } = new();
    public List<string> LiveEventLogs { get; set; } = new();
    public LatencyChartDto LatencyChart { get; set; } = new();
}

public class ZoneSummaryDto
{
    public int Id { get; set; }
    public string Code { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string SubnetCidr { get; set; } = string.Empty;
    public int TotalCount { get; set; }
    public int OnlineCount { get; set; }
    public int OfflineCount { get; set; }
}

public class NodeSummaryDto
{
    public int Id { get; set; }
    public int? ParentId { get; set; }
    public string NodeType { get; set; } = string.Empty;
    public string ZoneCode { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string ParentName { get; set; } = string.Empty;
    public string ZoneName { get; set; } = string.Empty;
    public string EndpointDisplay { get; set; } = string.Empty;
    public string Status { get; set; } = string.Empty;
    public string StatusLabel { get; set; } = string.Empty;
    public bool InMaintenance { get; set; }
    public double? LastLatencyMs { get; set; }
    public string LastCheckedAtVn { get; set; } = string.Empty;
}

public class AlertSummaryDto
{
    public int Id { get; set; }
    public string CreatedAtVn { get; set; } = string.Empty;
    public string LastSeenAtVn { get; set; } = string.Empty;
    public int OccurrenceCount { get; set; } = 1;
    public string Severity { get; set; } = string.Empty;
    public string Title { get; set; } = string.Empty;
    public string RootCauseHint { get; set; } = string.Empty;
    public bool IsResolved { get; set; }
}

public class LatencyChartDto
{
    public List<string> Labels { get; set; } = new();
    public List<ChartSeriesDto> Series { get; set; } = new();
}

public class ChartSeriesDto
{
    public string NodeName { get; set; } = string.Empty;
    public List<double?> Values { get; set; } = new();
}
