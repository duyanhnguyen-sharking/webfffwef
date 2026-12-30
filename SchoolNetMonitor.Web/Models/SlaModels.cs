namespace SchoolNetMonitor.Web.Models;

public class DailySlaSummary
{
    public int Id { get; set; }
    public string DateVn { get; set; } = string.Empty; // yyyy-MM-dd (Vietnam +07:00)
    public int NodeId { get; set; }
    public string NodeName { get; set; } = string.Empty;
    public string ZoneName { get; set; } = string.Empty;
    public int TotalChecks { get; set; }
    public int SuccessfulChecks { get; set; }
    public int FailedChecks { get; set; }
    public double LatencySumMs { get; set; }
    public int LatencySamples { get; set; }
    public double MaxLatencyMs { get; set; }
    public int NewIncidentsCount { get; set; }
}

public class DailyTrendPoint
{
    public string DateVn { get; set; } = string.Empty;
    public string Label { get; set; } = string.Empty;
    public int TotalChecks { get; set; }
    public int FailedChecks { get; set; }
    public double UptimePercent { get; set; }
    public double AvgLatencyMs { get; set; }
    public int IncidentsCount { get; set; }
}

public class ZoneSlaItem
{
    public string ZoneName { get; set; } = string.Empty;
    public int NodesCount { get; set; }
    public int TotalChecks { get; set; }
    public int SuccessfulChecks { get; set; }
    public double UptimePercent { get; set; }
    public double AvgLatencyMs { get; set; }
    public int IncidentsCount { get; set; }
    public double? MttrMinutes { get; set; }
}

public class NodeSlaItem
{
    public int NodeId { get; set; }
    public string NodeName { get; set; } = string.Empty;
    public string ZoneName { get; set; } = string.Empty;
    public int TotalChecks { get; set; }
    public int SuccessfulChecks { get; set; }
    public int FailedChecks { get; set; }
    public double UptimePercent { get; set; }
    public double AvgLatencyMs { get; set; }
    public double MaxLatencyMs { get; set; }
    public int IncidentsCount { get; set; }
    public int ResolvedIncidentsCount { get; set; }
    public double? MttrMinutes { get; set; }
    public string SlaGrade { get; set; } = "Chưa có dữ liệu";
}

public class SlaReportViewModel
{
    public int SelectedDays { get; set; } = 7;
    public string PeriodLabel { get; set; } = string.Empty;
    public string GeneratedAtVn { get; set; } = string.Empty;
    public int ActiveDaysCount { get; set; }
    public int TotalChecks { get; set; }
    public int TotalSuccessfulChecks { get; set; }
    public int TotalFailedChecks { get; set; }
    public double OverallUptimePercent { get; set; }
    public double OverallAvgLatencyMs { get; set; }
    public int TotalIncidents { get; set; }
    public int ResolvedIncidents { get; set; }
    public int OpenIncidents { get; set; }
    public double? MttdSeconds { get; set; }
    public string MttdBasisNote { get; set; } = string.Empty;
    public double? MttrMinutes { get; set; }
    public string MttrFormatted { get; set; } = "-";
    public string MttdFormatted { get; set; } = "-";

    public List<DailyTrendPoint> DailyTrend { get; set; } = new();
    public List<ZoneSlaItem> ZoneSummaries { get; set; } = new();
    public List<NodeSlaItem> NodeSummaries { get; set; } = new();
}
