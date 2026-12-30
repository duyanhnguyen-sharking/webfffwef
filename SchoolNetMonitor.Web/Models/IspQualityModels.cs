namespace SchoolNetMonitor.Web.Models;

public class IspQualityRecord
{
    public int Id { get; set; }
    public DateTime MeasuredAtUtc { get; set; } = DateTime.UtcNow;
    public string MeasuredAtVn { get; set; } = string.Empty;
    public int HourOfDayVn { get; set; }
    public string TriggerSource { get; set; } = "Thủ công";
    public string TargetHost { get; set; } = "8.8.8.8";
    public double AvgLatencyMs { get; set; }
    public double MinLatencyMs { get; set; }
    public double MaxLatencyMs { get; set; }
    public double JitterMs { get; set; }
    public double PacketLossPct { get; set; }
    public double? GoogleDnsMs { get; set; }
    public double? CloudflareDnsMs { get; set; }
    public double? IspLocalDnsMs { get; set; }
    public string IspLocalDnsServer { get; set; } = string.Empty;
    public double? DownloadMbps { get; set; }
    public long DownloadBytes { get; set; }
    public string SpeedTestSource { get; set; } = string.Empty;
    public string QualityGrade { get; set; } = "Chưa đo";
    public string Notes { get; set; } = string.Empty;
}

public class IspQualitySettings
{
    public bool Enabled { get; set; } = true;
    public int IntervalMinutes { get; set; } = 30;
    public string PingHost { get; set; } = "8.8.8.8";
    public int PingSamplesCount { get; set; } = 5;
    public string DnsTestDomain { get; set; } = "google.com";
    public bool EnableDownloadSpeedTest { get; set; } = true;
    public string SpeedTestUrl { get; set; } = "https://speed.cloudflare.com/__down?bytes=2000000";
}

public class HourlyIspPoint
{
    public int Hour { get; set; }
    public string Label { get; set; } = string.Empty;
    public int SamplesCount { get; set; }
    public double? AvgLatencyMs { get; set; }
    public double? AvgJitterMs { get; set; }
    public double? AvgPacketLossPct { get; set; }
    public double? AvgDownloadMbps { get; set; }
}

public class IspQualityPageViewModel
{
    public int SelectedDays { get; set; } = 7;
    public IspQualitySettings Settings { get; set; } = new();
    public IspQualityRecord? LatestRecord { get; set; }
    public string ActiveLocalDnsServer { get; set; } = "-";
    public int TotalMeasurements { get; set; }
    public double AvgLatencyMs { get; set; }
    public double AvgJitterMs { get; set; }
    public double AvgPacketLossPct { get; set; }
    public double? AvgDownloadMbps { get; set; }
    public double? AvgGoogleDnsMs { get; set; }
    public double? AvgCloudflareDnsMs { get; set; }
    public double? AvgIspLocalDnsMs { get; set; }
    public string FastestDnsLabel { get; set; } = "-";
    public string PeakSlowHourLabel { get; set; } = "-";
    public List<HourlyIspPoint> HourlyProfile { get; set; } = new();
    public List<IspQualityRecord> RecentRecords { get; set; } = new();
}
