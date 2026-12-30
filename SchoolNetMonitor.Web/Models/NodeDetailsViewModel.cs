namespace SchoolNetMonitor.Web.Models;

public class NodeDetailsViewModel
{
    public NetworkNode Node { get; set; } = new();
    public int TotalChecks { get; set; }
    public int ReachableChecks { get; set; }
    public double UptimePercent { get; set; }
    public double PacketLossPercent { get; set; }
    public double MinLatencyMs { get; set; }
    public double AvgLatencyMs { get; set; }
    public double MaxLatencyMs { get; set; }
    public double JitterMs { get; set; }
    public List<MetricRecord> RecentMetrics { get; set; } = new();
    public List<IncidentAlert> RecentAlerts { get; set; } = new();
    public List<string> ChartLabels { get; set; } = new();
    public List<double?> ChartValues { get; set; } = new();
}
