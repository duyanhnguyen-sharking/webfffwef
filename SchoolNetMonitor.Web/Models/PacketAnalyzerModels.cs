namespace SchoolNetMonitor.Web.Models;

public class ParsedPacketItem
{
    public int PacketNumber { get; set; }
    public string TimestampText { get; set; } = "-";
    public DateTime? TimestampUtc { get; set; }
    public double RelativeSeconds { get; set; }
    public int LengthBytes { get; set; }
    public string LinkProtocol { get; set; } = string.Empty;
    public string NetworkProtocol { get; set; } = "Other";
    public string AppProtocol { get; set; } = string.Empty;
    public string SrcMac { get; set; } = string.Empty;
    public string DstMac { get; set; } = string.Empty;
    public string SrcIp { get; set; } = "-";
    public int? SrcPort { get; set; }
    public string DstIp { get; set; } = "-";
    public int? DstPort { get; set; }
    public int? Ttl { get; set; }
    public string TcpFlags { get; set; } = string.Empty;
    public string InfoSummary { get; set; } = string.Empty;
    public string ExtractedDomain { get; set; } = string.Empty;
    public string ExtractedProxyLeak { get; set; } = string.Empty;
}

public class PacketFlowSummary
{
    public string SrcIp { get; set; } = string.Empty;
    public int? SrcPort { get; set; }
    public string DstIp { get; set; } = string.Empty;
    public int? DstPort { get; set; }
    public string Protocol { get; set; } = string.Empty;
    public string AppProtocol { get; set; } = string.Empty;
    public string DomainOrSni { get; set; } = string.Empty;
    public int PacketCount { get; set; }
    public long TotalBytes { get; set; }
    public string FlagsObserved { get; set; } = string.Empty;
}

public class PacketProtocolStat
{
    public string Protocol { get; set; } = string.Empty;
    public int PacketCount { get; set; }
    public long TotalBytes { get; set; }
    public double PercentPackets { get; set; }
}

public class PacketTalkerStat
{
    public string IpAddress { get; set; } = string.Empty;
    public int PacketsSent { get; set; }
    public int PacketsReceived { get; set; }
    public long BytesSent { get; set; }
    public int UniqueDstPorts { get; set; }
    public int SynOnlyCount { get; set; }
}

public class PacketAnomalyFinding
{
    public string RuleId { get; set; } = string.Empty;
    public string Title { get; set; } = string.Empty;
    public string Severity { get; set; } = "Warning";
    public string SourceIp { get; set; } = "-";
    public string TargetInfo { get; set; } = "-";
    public string Evidence { get; set; } = string.Empty;
    public string Recommendation { get; set; } = string.Empty;
}

public class DiscoveredCaptureFile
{
    public string Label { get; set; } = string.Empty;
    public string FilePath { get; set; } = string.Empty;
    public long SizeBytes { get; set; }
    public string LastModifiedVn { get; set; } = string.Empty;
}

public class PacketAnalysisReport
{
    public string ReportId { get; set; } = Guid.NewGuid().ToString("N");
    public string SourceLabel { get; set; } = string.Empty;
    public string CaptureFormat { get; set; } = string.Empty;
    public string AnalyzedAtVn { get; set; } = string.Empty;
    public long AnalysisDurationMs { get; set; }
    public int TotalPackets { get; set; }
    public long TotalBytes { get; set; }
    public double CaptureDurationSeconds { get; set; }
    public double PacketsPerSecond { get; set; }
    public double AverageMbps { get; set; }
    public int UniqueFlowsCount { get; set; }
    public int CriticalAlertsCount { get; set; }
    public int WarningAlertsCount { get; set; }
    public string? SavedCapturePath { get; set; }
    public string? ErrorMessage { get; set; }

    public List<PacketProtocolStat> ProtocolStats { get; set; } = new();
    public List<PacketTalkerStat> TopTalkers { get; set; } = new();
    public List<PacketAnomalyFinding> Findings { get; set; } = new();
    public List<PacketFlowSummary> TopFlows { get; set; } = new();
    public List<ParsedPacketItem> SamplePackets { get; set; } = new();
    public List<string> ExtractedDomains { get; set; } = new();
}

public class LiveCaptureAdapterOption
{
    public string Name { get; set; } = string.Empty;
    public string IpAddress { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;
}

public class PacketAnalyzerPageViewModel
{
    public string ActiveTab { get; set; } = "pcap";
    public string LocalFilePath { get; set; } = string.Empty;
    public string SelectedCaptureIp { get; set; } = string.Empty;
    public int CaptureSeconds { get; set; } = 5;
    public bool SaveCapturedPcap { get; set; } = true;
    public bool SendTelegramOnAlert { get; set; }
    public List<DiscoveredCaptureFile> DiscoveredFiles { get; set; } = new();
    public List<LiveCaptureAdapterOption> Adapters { get; set; } = new();
    public PacketAnalysisReport? Report { get; set; }
}
