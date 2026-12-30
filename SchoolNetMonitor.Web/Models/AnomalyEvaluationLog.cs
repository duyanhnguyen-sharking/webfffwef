namespace SchoolNetMonitor.Web.Models;

public class AnomalyEvaluationLog
{
    public int Id { get; set; }
    public DateTime CheckedAt { get; set; }
    public string NodeName { get; set; } = string.Empty;
    public double LatencyMs { get; set; }
    public bool StaticThresholdAlert { get; set; }
    public bool MlSpikeAlert { get; set; }
    public double MlPValue { get; set; }
    public double MlScore { get; set; }
    public string DetectionMethod { get; set; } = string.Empty;
    public int RawOfflineCount { get; set; }
    public int SuppressedNoiseCount { get; set; }
}
