namespace SchoolNetMonitor.Web.Models;

public class NodeEvaluationSummary
{
    public string NodeName { get; set; } = string.Empty;
    public int SamplesCount { get; set; }
    public double AvgLatencyMs { get; set; }
    public double MaxLatencyMs { get; set; }
    public int StaticAlertCount { get; set; }
    public int MlSpikeCount { get; set; }
    public double MaxMlScore { get; set; }
    public string LatestMethod { get; set; } = string.Empty;
}

public class EvaluationLogRowDto
{
    public string CheckedAtVn { get; set; } = string.Empty;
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

public class LiveInfraEvaluationReport
{
    public string GeneratedAtVn { get; set; } = string.Empty;
    public int TotalSamples { get; set; }
    public int StaticAlertsCount { get; set; }
    public double StaticAlertRatePct { get; set; }
    public int MlSpikesCount { get; set; }
    public double MlSpikeRatePct { get; set; }
    public int AgreementCount { get; set; }
    public int TotalRawOfflineEvents { get; set; }
    public int TotalSuppressedNoiseEvents { get; set; }
    public double NoiseReductionPct { get; set; }
    public int TotalMetricRecords24h { get; set; }
    public int TotalOpenIncidents { get; set; }
    public int TotalResolvedIncidents { get; set; }
    public double ProcessMemoryMb { get; set; }
    public List<NodeEvaluationSummary> NodeSummaries { get; set; } = new();
    public List<EvaluationLogRowDto> RecentLogs { get; set; } = new();
}

public class DatasetLabelDistributionItem
{
    public string RawLabel { get; set; } = string.Empty;
    public string BinaryClass { get; set; } = string.Empty;
    public int Count { get; set; }
}

public class DatasetModelBenchmarkResult
{
    public string AlgorithmName { get; set; } = string.Empty;
    public bool SupportsCalibratedAuc { get; set; }
    public double AccuracyPct { get; set; }
    public double PrecisionPct { get; set; }
    public double RecallPct { get; set; }
    public double F1ScorePct { get; set; }
    public double FalsePositiveRatePct { get; set; }
    public double AucPct { get; set; }
    public long TruePositives { get; set; }
    public long FalsePositives { get; set; }
    public long TrueNegatives { get; set; }
    public long FalseNegatives { get; set; }
    public long TrainDurationMs { get; set; }
    public long InferenceDurationMs { get; set; }
    public double MicrosecondsPerSample { get; set; }
    public bool IsBestModel { get; set; }
    public string? ModelError { get; set; }
}

public class DatasetBenchmarkReport
{
    public string ReportId { get; set; } = Guid.NewGuid().ToString("N");
    public string SourceLabel { get; set; } = string.Empty;
    public string AnalyzedAtVn { get; set; } = string.Empty;
    public int TotalRowsRead { get; set; }
    public int UsableRowsCount { get; set; }
    public int SkippedRowsCount { get; set; }
    public int TrainRowsCount { get; set; }
    public int TestRowsCount { get; set; }
    public string DetectedLabelColumn { get; set; } = string.Empty;
    public List<string> FeatureColumnsUsed { get; set; } = new();
    public int PositiveRowsCount { get; set; }
    public int NegativeRowsCount { get; set; }
    public long TotalDurationMs { get; set; }
    public string? BestModelName { get; set; }
    public string? ErrorMessage { get; set; }

    public List<DatasetLabelDistributionItem> LabelDistribution { get; set; } = new();
    public List<DatasetModelBenchmarkResult> ModelResults { get; set; } = new();
}

public class DiscoveredDatasetFile
{
    public string Label { get; set; } = string.Empty;
    public string FilePath { get; set; } = string.Empty;
    public long SizeBytes { get; set; }
    public string LastModifiedVn { get; set; } = string.Empty;
}

public class AiBenchmarkPageViewModel
{
    public string ActiveTab { get; set; } = "infra";
    public string LocalCsvPath { get; set; } = string.Empty;
    public string LabelColumnOverride { get; set; } = string.Empty;
    public double TestFraction { get; set; } = 0.2;
    public int MaxRows { get; set; } = 30_000;
    public List<DiscoveredDatasetFile> DiscoveredDatasets { get; set; } = new();
    public LiveInfraEvaluationReport LiveReport { get; set; } = new();
    public DatasetBenchmarkReport? DatasetReport { get; set; }
}
