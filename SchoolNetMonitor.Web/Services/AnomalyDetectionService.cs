using Microsoft.ML;
using Microsoft.ML.Data;
using SchoolNetMonitor.Web.Models;

namespace SchoolNetMonitor.Web.Services;

public record SpikeDetectionOutcome(
    bool IsSpike,
    bool RawSsaSpike,
    double Score,
    double PValue,
    string MethodUsed);

public record SecurityFinding(
    string Title,
    AlertSeverity Severity,
    string RootCauseHint,
    string SuggestedAction);

public class AnomalyDetectionService
{
    private const int SsaTrainingWindowSize = 12;
    private const int SsaSeasonalitySize = 4;
    private const int SsaPValueHistory = 6;
    private const int MinimumSamplesForSsa = SsaTrainingWindowSize + 2;

    private readonly MLContext _mlContext = new(seed: 42);
    private readonly object _mlLock = new();
    private readonly ThresholdSettingsService _thresholdService;

    public AnomalyDetectionService(ThresholdSettingsService thresholdService)
    {
        _thresholdService = thresholdService;
    }

    private sealed class LatencyInput
    {
        public float Value { get; set; }
    }

    private sealed class SpikePrediction
    {
        [VectorType(3)]
        public double[] Prediction { get; set; } = Array.Empty<double>();
    }

    public SpikeDetectionOutcome DetectLatencySpike(IReadOnlyList<double> historicalLatencies, double currentLatency)
    {
        var settings = _thresholdService.GetSettings();
        if (!settings.EnableMlAnomalyDetection)
        {
            return new SpikeDetectionOutcome(false, false, 0, 1.0, "ML.NET đã tắt");
        }

        if (historicalLatencies.Count < MinimumSamplesForSsa)
        {
            return DetectWarmupBaselineSpike(historicalLatencies, currentLatency, settings);
        }

        var min = historicalLatencies.Min();
        var max = historicalLatencies.Max();
        if (max - min < 0.05)
        {
            var jumped = currentLatency - max >= settings.MlMinDeltaMs && currentLatency >= settings.MlMinTriggerLatencyMs;
            return new SpikeDetectionOutcome(jumped, jumped, Math.Round(currentLatency - max, 2), jumped ? 0.001 : 1.0, "ML.NET SSA (Zero-Var Guard)");
        }

        var series = historicalLatencies
            .Concat(new[] { currentLatency })
            .Select(v => new LatencyInput { Value = (float)v })
            .ToList();

        lock (_mlLock)
        {
            var dataView = _mlContext.Data.LoadFromEnumerable(series);
            var pipeline = _mlContext.Transforms.DetectSpikeBySsa(
                outputColumnName: nameof(SpikePrediction.Prediction),
                inputColumnName: nameof(LatencyInput.Value),
                confidence: 95.0,
                pvalueHistoryLength: SsaPValueHistory,
                trainingWindowSize: SsaTrainingWindowSize,
                seasonalityWindowSize: SsaSeasonalitySize,
                side: Microsoft.ML.Transforms.TimeSeries.AnomalySide.Positive);

            var model = pipeline.Fit(dataView);
            var transformed = model.Transform(dataView);
            var predictions = _mlContext.Data
                .CreateEnumerable<SpikePrediction>(transformed, reuseRowObject: false)
                .ToList();

            var last = predictions.LastOrDefault();
            if (last?.Prediction is { Length: >= 3 })
            {
                var rawSpike = last.Prediction[0] >= 1.0;
                var score = double.IsNaN(last.Prediction[1]) ? 0 : Math.Round(last.Prediction[1], 3);
                var pValue = double.IsNaN(last.Prediction[2]) ? 1.0 : Math.Round(last.Prediction[2], 4);
                var filteredSpike = rawSpike
                    && score >= settings.MlMinDeltaMs
                    && currentLatency >= settings.MlMinTriggerLatencyMs;

                return new SpikeDetectionOutcome(filteredSpike, rawSpike, score, pValue, "ML.NET SSA + Noise Guard");
            }
        }

        return new SpikeDetectionOutcome(false, false, 0, 1.0, "ML.NET SSA + Noise Guard");
    }

    public List<SecurityFinding> AnalyzeRealTcpTraffic(TrafficOverviewViewModel traffic)
    {
        var settings = _thresholdService.GetSettings();
        var findings = new List<SecurityFinding>();

        foreach (var peer in traffic.TopRemotePeers.Where(p => p.IsSuspicious))
        {
            findings.Add(new SecurityFinding(
                Title: $"[An ninh] IP {peer.RemoteAddress} mở {peer.ConnectionCount} kết nối TCP đồng thời",
                Severity: AlertSeverity.Warning,
                RootCauseHint: $"Phát hiện địa chỉ {peer.RemoteAddress} duy trì {peer.ConnectionCount} kết nối TCP (vượt ngưỡng {settings.SuspiciousTcpConnectionsPerIp}, {peer.EstablishedCount} Established) tới các cổng {peer.PortsSample}.",
                SuggestedAction: $"Kiểm tra tiến trình đang kết nối tới {peer.RemoteAddress} trên máy chủ và cân nhắc giới hạn kết nối trên Firewall."));
        }

        var synSentCount = traffic.ActiveConnections.Count(c => c.State == "SynSent");
        if (synSentCount >= settings.SuspiciousSynSentThreshold)
        {
            findings.Add(new SecurityFinding(
                Title: $"[An ninh] Số kết nối chờ SYN tăng cao ({synSentCount} phiên)",
                Severity: AlertSeverity.Warning,
                RootCauseHint: $"Số kết nối TCP ở trạng thái SynSent vượt ngưỡng {settings.SuspiciousSynSentThreshold} (dấu hiệu nghẽn mạng hoặc quét cổng đi ra).",
                SuggestedAction: "Kiểm tra danh sách kết nối TCP đang hoạt động trong mục Kết nối & Lưu lượng Thật."));
        }

        var totalBw = Math.Round(traffic.TotalDownloadKBps + traffic.TotalUploadKBps, 1);
        if (settings.BandwidthWarningKBps > 0 && totalBw >= settings.BandwidthWarningKBps)
        {
            findings.Add(new SecurityFinding(
                Title: $"[Băng thông] Lưu lượng mạng vượt ngưỡng ({totalBw} KB/s)",
                Severity: AlertSeverity.Warning,
                RootCauseHint: $"Tổng băng thông Download ({traffic.TotalDownloadKBps} KB/s) + Upload ({traffic.TotalUploadKBps} KB/s) vượt ngưỡng cài đặt {settings.BandwidthWarningKBps} KB/s.",
                SuggestedAction: "Kiểm tra mục Kết nối & Lưu lượng Thật để xác định kết nối hoặc tác vụ đang chiếm băng thông."));
        }

        return findings;
    }

    private static SpikeDetectionOutcome DetectWarmupBaselineSpike(
        IReadOnlyList<double> history,
        double currentLatency,
        MonitoringThresholdsSettings settings)
    {
        if (history.Count < 4)
        {
            return new SpikeDetectionOutcome(false, false, 0, 1.0, $"Warmup ({history.Count}/{MinimumSamplesForSsa})");
        }

        var mean = history.Average();
        var variance = history.Sum(x => Math.Pow(x - mean, 2)) / history.Count;
        var stdDev = Math.Sqrt(variance);
        var threshold = mean + Math.Max(settings.MlMinDeltaMs * 1.5, 3.0 * stdDev);
        var isSpike = currentLatency > threshold && currentLatency >= settings.MlMinTriggerLatencyMs;

        return new SpikeDetectionOutcome(
            isSpike,
            isSpike,
            Math.Round(currentLatency - mean, 2),
            isSpike ? 0.01 : 0.5,
            $"Warmup Z-Score ({history.Count}/{MinimumSamplesForSsa})");
    }
}
