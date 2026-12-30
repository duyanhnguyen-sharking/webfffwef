namespace SchoolNetMonitor.Web.Models;

public class MetricRecord
{
    public int Id { get; set; }
    public int NodeId { get; set; }
    public NetworkNode? Node { get; set; }

    public DateTime CheckedAt { get; set; } = DateTime.UtcNow;
    public bool IsReachable { get; set; }
    public double LatencyMs { get; set; }
    public string StatusMessage { get; set; } = string.Empty;
}
