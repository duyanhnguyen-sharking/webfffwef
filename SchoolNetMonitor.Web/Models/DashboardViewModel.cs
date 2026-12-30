namespace SchoolNetMonitor.Web.Models;

public class DashboardViewModel
{
    public int TotalNodes { get; set; }
    public int OnlineNodes { get; set; }
    public int WarningNodes { get; set; }
    public int OfflineNodes { get; set; }
    public int ActiveAlertsCount { get; set; }
    public double AverageLatencyMs { get; set; }

    public List<NetworkZone> Zones { get; set; } = new();
    public List<NetworkNode> Nodes { get; set; } = new();
    public List<IncidentAlert> RecentAlerts { get; set; } = new();
    public List<MetricRecord> RecentMetrics { get; set; } = new();
}
