using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.ML;
using Microsoft.ML.Data;
using SchoolNetMonitor.Web.Data;
using SchoolNetMonitor.Web.Models;

namespace SchoolNetMonitor.Web.Services;

public class AiBenchmarkService
{
    private const int DefaultMaxRows = 30_000;
    private const int HardMaxRows = 100_000;

    private static readonly string[] LabelColumnCandidates =
    {
        "label", "attack_cat", "class", "attack", "is_attack", "target", "category", "anomaly"
    };

    private static readonly HashSet<string> BenignTokens = new(StringComparer.OrdinalIgnoreCase)
    {
        "benign", "normal", "0", "false", "clean", "safe", "legit", "no", "none", "ok"
    };

    private static readonly HashSet<string> IgnoredIdentifierColumns = new(StringComparer.OrdinalIgnoreCase)
    {
        "id", "flow id", "flow_id", "flowid", "src ip", "source ip", "srcip",
        "dst ip", "destination ip", "dstip", "timestamp", "date", "time"
    };

    private readonly string _datasetsDirectory;
    private readonly ConcurrentDictionary<string, DatasetBenchmarkReport> _datasetReportCache = new();
    private readonly ConcurrentQueue<string> _cacheOrder = new();

    private sealed class DynamicFeatureRow
    {
        public bool Label { get; set; }
        public float[] Features { get; set; } = Array.Empty<float>();
    }

    private sealed class BinaryPredictionRow
    {
        public bool Label { get; set; }
        public bool PredictedLabel { get; set; }
    }

    private sealed record TrainerSpec(
        string Name,
        bool SupportsCalibratedAuc,
        Func<MLContext, IEstimator<ITransformer>> BuildEstimator);

    public AiBenchmarkService(IWebHostEnvironment env)
    {
        _datasetsDirectory = Path.Combine(env.ContentRootPath, "App_Data", "datasets");
        Directory.CreateDirectory(_datasetsDirectory);
    }

    public string DatasetsDirectory => _datasetsDirectory;

    public async Task<LiveInfraEvaluationReport> BuildLiveInfraEvaluationAsync(
        AppDbContext db,
        CancellationToken ct = default)
    {
        var logs = await db.AnomalyEvaluationLogs
            .OrderByDescending(e => e.CheckedAt)
            .ToListAsync(ct);

        var totalMetric24h = await db.MetricRecords.CountAsync(ct);
        var openIncidents = await db.IncidentAlerts.CountAsync(a => !a.IsResolved, ct);
        var resolvedIncidents = await db.IncidentAlerts.CountAsync(a => a.IsResolved, ct);

        var procMemMb = Math.Round(Process.GetCurrentProcess().WorkingSet64 / (1024.0 * 1024.0), 1);

        var report = new LiveInfraEvaluationReport
        {
            GeneratedAtVn = VietnamTimeHelper.Format(DateTime.UtcNow),
            TotalSamples = logs.Count,
            TotalMetricRecords24h = totalMetric24h,
            TotalOpenIncidents = openIncidents,
            TotalResolvedIncidents = resolvedIncidents,
            ProcessMemoryMb = procMemMb
        };

        if (logs.Count == 0)
        {
            return report;
        }

        report.StaticAlertsCount = logs.Count(l => l.StaticThresholdAlert);
        report.MlSpikesCount = logs.Count(l => l.MlSpikeAlert);
        report.AgreementCount = logs.Count(l => l.StaticThresholdAlert && l.MlSpikeAlert);
        report.StaticAlertRatePct = Math.Round(report.StaticAlertsCount * 100.0 / logs.Count, 2);
        report.MlSpikeRatePct = Math.Round(report.MlSpikesCount * 100.0 / logs.Count, 2);

        // One RawOfflineCount/SuppressedNoiseCount is recorded per probed node inside each cycle;
        // group by CheckedAt timestamp so each monitoring cycle contributes once without multiplying by node count.
        var perCycleRootCause = logs
            .GroupBy(l => l.CheckedAt)
            .Select(g => new
            {
                RawOffline = g.Max(x => x.RawOfflineCount),
                Suppressed = g.Max(x => x.SuppressedNoiseCount)
            })
            .ToList();

        report.TotalRawOfflineEvents = perCycleRootCause.Sum(c => c.RawOffline);
        report.TotalSuppressedNoiseEvents = perCycleRootCause.Sum(c => c.Suppressed);
        report.NoiseReductionPct = report.TotalRawOfflineEvents > 0
            ? Math.Round(report.TotalSuppressedNoiseEvents * 100.0 / report.TotalRawOfflineEvents, 1)
            : 0;

        report.NodeSummaries = logs
            .GroupBy(l => l.NodeName)
            .Select(g => new NodeEvaluationSummary
            {
                NodeName = g.Key,
                SamplesCount = g.Count(),
                AvgLatencyMs = Math.Round(g.Average(x => x.LatencyMs), 2),
                MaxLatencyMs = Math.Round(g.Max(x => x.LatencyMs), 2),
                StaticAlertCount = g.Count(x => x.StaticThresholdAlert),
                MlSpikeCount = g.Count(x => x.MlSpikeAlert),
                MaxMlScore = Math.Round(g.Max(x => x.MlScore), 2),
                LatestMethod = g.OrderByDescending(x => x.CheckedAt).First().DetectionMethod
            })
            .OrderByDescending(n => n.SamplesCount)
            .ThenBy(n => n.NodeName)
            .ToList();

        report.RecentLogs = logs
            .Take(100)
            .Select(l => new EvaluationLogRowDto
            {
                CheckedAtVn = VietnamTimeHelper.Format(l.CheckedAt),
                NodeName = l.NodeName,
                LatencyMs = l.LatencyMs,
                StaticThresholdAlert = l.StaticThresholdAlert,
                MlSpikeAlert = l.MlSpikeAlert,
                MlPValue = l.MlPValue,
                MlScore = l.MlScore,
                DetectionMethod = l.DetectionMethod,
                RawOfflineCount = l.RawOfflineCount,
                SuppressedNoiseCount = l.SuppressedNoiseCount
            })
            .ToList();

        return report;
    }

    public List<DiscoveredDatasetFile> DiscoverDatasetFiles()
    {
        var list = new List<DiscoveredDatasetFile>();
        try
        {
            if (!Directory.Exists(_datasetsDirectory))
            {
                return list;
            }

            foreach (var file in Directory.EnumerateFiles(_datasetsDirectory, "*.csv", SearchOption.TopDirectoryOnly)
                         .Select(f => new FileInfo(f))
                         .OrderByDescending(f => f.LastWriteTimeUtc)
                         .Take(20))
            {
                list.Add(new DiscoveredDatasetFile
                {
                    Label = file.Name,
                    FilePath = file.FullName,
                    SizeBytes = file.Length,
                    LastModifiedVn = VietnamTimeHelper.Format(file.LastWriteTimeUtc)
                });
            }
        }
        catch
        {
            // Ignore unreadable directory errors.
        }

        return list;
    }

    public async Task<DatasetBenchmarkReport> RunCsvBenchmarkLocalAsync(
        string filePath,
        string? labelColumnOverride,
        double testFraction,
        int maxRows,
        CancellationToken ct = default)
    {
        var cleanPath = (filePath ?? string.Empty).Trim().Trim('"');
        if (string.IsNullOrWhiteSpace(cleanPath))
        {
            return CreateDatasetError("Đường dẫn trống", "Vui lòng chọn hoặc nhập đường dẫn tệp .csv hợp lệ.");
        }

        if (!File.Exists(cleanPath))
        {
            return CreateDatasetError(cleanPath, $"Không tìm thấy tệp dữ liệu tại: {cleanPath}");
        }

        try
        {
            using var fs = new FileStream(cleanPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            return await RunCsvBenchmarkStreamAsync(fs, cleanPath, labelColumnOverride, testFraction, maxRows, ct);
        }
        catch (Exception ex)
        {
            return CreateDatasetError(cleanPath, $"Không thể đọc tệp CSV: {ex.Message}");
        }
    }

    public async Task<DatasetBenchmarkReport> RunCsvBenchmarkUploadAsync(
        Stream stream,
        string fileName,
        string? labelColumnOverride,
        double testFraction,
        int maxRows,
        CancellationToken ct = default)
    {
        var safeName = Path.GetFileName(fileName ?? "dataset.csv");
        if (stream == null)
        {
            return CreateDatasetError(safeName, "Không nhận được dữ liệu tệp CSV.");
        }

        try
        {
            return await RunCsvBenchmarkStreamAsync(stream, $"Upload: {safeName}", labelColumnOverride, testFraction, maxRows, ct);
        }
        catch (Exception ex)
        {
            return CreateDatasetError(safeName, $"Lỗi xử lý tệp CSV: {ex.Message}");
        }
    }

    public DatasetBenchmarkReport? GetCachedDatasetReport(string? reportId)
    {
        if (string.IsNullOrWhiteSpace(reportId))
        {
            return null;
        }
        return _datasetReportCache.TryGetValue(reportId, out var rep) ? rep : null;
    }

    public byte[] BuildLiveReportCsvBytes(LiveInfraEvaluationReport report)
    {
        var sb = new StringBuilder();
        sb.AppendLine("CheckedAt_VN,NodeName,LatencyMs,StaticThresholdAlert,MlSpikeAlert,MlPValue,MlScore,DetectionMethod,RawOfflineCount,SuppressedNoiseCount");
        foreach (var row in report.RecentLogs)
        {
            sb.AppendLine(string.Join(",",
                CsvCell(row.CheckedAtVn),
                CsvCell(row.NodeName),
                CsvCell(row.LatencyMs.ToString(CultureInfo.InvariantCulture)),
                CsvCell(row.StaticThresholdAlert ? "1" : "0"),
                CsvCell(row.MlSpikeAlert ? "1" : "0"),
                CsvCell(row.MlPValue.ToString(CultureInfo.InvariantCulture)),
                CsvCell(row.MlScore.ToString(CultureInfo.InvariantCulture)),
                CsvCell(row.DetectionMethod),
                CsvCell(row.RawOfflineCount.ToString(CultureInfo.InvariantCulture)),
                CsvCell(row.SuppressedNoiseCount.ToString(CultureInfo.InvariantCulture))));
        }
        return EncodeUtf8Bom(sb.ToString());
    }

    public byte[] BuildDatasetReportCsvBytes(DatasetBenchmarkReport report)
    {
        var sb = new StringBuilder();
        sb.AppendLine("Dataset,Algorithm,AccuracyPct,PrecisionPct,RecallPct,F1ScorePct,FalsePositiveRatePct,AucPct,TP,FP,TN,FN,TrainMs,InferenceMs,MicrosecondsPerSample,IsBest");
        foreach (var m in report.ModelResults)
        {
            sb.AppendLine(string.Join(",",
                CsvCell(report.SourceLabel),
                CsvCell(m.AlgorithmName),
                CsvCell(m.AccuracyPct.ToString(CultureInfo.InvariantCulture)),
                CsvCell(m.PrecisionPct.ToString(CultureInfo.InvariantCulture)),
                CsvCell(m.RecallPct.ToString(CultureInfo.InvariantCulture)),
                CsvCell(m.F1ScorePct.ToString(CultureInfo.InvariantCulture)),
                CsvCell(m.FalsePositiveRatePct.ToString(CultureInfo.InvariantCulture)),
                CsvCell(m.SupportsCalibratedAuc ? m.AucPct.ToString(CultureInfo.InvariantCulture) : "N/A"),
                CsvCell(m.TruePositives.ToString(CultureInfo.InvariantCulture)),
                CsvCell(m.FalsePositives.ToString(CultureInfo.InvariantCulture)),
                CsvCell(m.TrueNegatives.ToString(CultureInfo.InvariantCulture)),
                CsvCell(m.FalseNegatives.ToString(CultureInfo.InvariantCulture)),
                CsvCell(m.TrainDurationMs.ToString(CultureInfo.InvariantCulture)),
                CsvCell(m.InferenceDurationMs.ToString(CultureInfo.InvariantCulture)),
                CsvCell(m.MicrosecondsPerSample.ToString(CultureInfo.InvariantCulture)),
                CsvCell(m.IsBestModel ? "TRUE" : "FALSE")));
        }
        return EncodeUtf8Bom(sb.ToString());
    }

    private async Task<DatasetBenchmarkReport> RunCsvBenchmarkStreamAsync(
        Stream stream,
        string sourceLabel,
        string? labelColumnOverride,
        double testFraction,
        int maxRows,
        CancellationToken ct)
    {
        var totalSw = Stopwatch.StartNew();
        var clampedTestFrac = Math.Clamp(testFraction, 0.1, 0.4);
        var cappedRows = maxRows <= 0 ? DefaultMaxRows : Math.Clamp(maxRows, 50, HardMaxRows);

        using var reader = new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: true, bufferSize: 32768, leaveOpen: true);

        string? headerLine = null;
        while (!reader.EndOfStream)
        {
            var ln = await reader.ReadLineAsync(ct);
            if (ln != null && ln.Contains('\0'))
            {
                return CreateDatasetError(sourceLabel, "Tệp chứa dữ liệu nhị phân (không phải CSV văn bản thuần).");
            }
            if (!string.IsNullOrWhiteSpace(ln))
            {
                headerLine = ln;
                break;
            }
        }

        if (string.IsNullOrWhiteSpace(headerLine))
        {
            return CreateDatasetError(sourceLabel, "Tệp CSV rỗng hoặc không có dòng tiêu đề cột.");
        }

        var delimiter = DetectDelimiter(headerLine);
        var headers = ParseCsvRow(headerLine, delimiter)
            .Select(h => h.Trim())
            .ToArray();

        if (headers.Length < 2)
        {
            return CreateDatasetError(sourceLabel, "Tệp CSV phải có ít nhất 2 cột (ít nhất 1 cột đặc trưng số và 1 cột nhãn).");
        }

        var rawRows = new List<string[]>(Math.Min(cappedRows, 4096));
        while (!reader.EndOfStream && rawRows.Count < cappedRows)
        {
            ct.ThrowIfCancellationRequested();
            var ln = await reader.ReadLineAsync(ct);
            if (string.IsNullOrWhiteSpace(ln))
            {
                continue;
            }
            if (ln.Contains('\0'))
            {
                return CreateDatasetError(sourceLabel, "Tệp chứa dữ liệu nhị phân.");
            }
            rawRows.Add(ParseCsvRow(ln, delimiter));
        }

        if (rawRows.Count < 20)
        {
            return CreateDatasetError(sourceLabel, $"Tệp chỉ có {rawRows.Count} dòng dữ liệu — cần tối thiểu 20 dòng để chia tập Train/Test và đánh giá ML.NET.");
        }

        var labelIndex = ResolveLabelColumnIndex(headers, rawRows, labelColumnOverride, out var labelErr);
        if (labelIndex < 0)
        {
            return CreateDatasetError(sourceLabel, labelErr);
        }

        var featureIndices = DetectNumericFeatureIndices(headers, rawRows, labelIndex);
        if (featureIndices.Count == 0)
        {
            return CreateDatasetError(sourceLabel, "Không tìm thấy cột đặc trưng dạng số nào hợp lệ trong tệp CSV.");
        }

        var posRows = new List<DynamicFeatureRow>();
        var negRows = new List<DynamicFeatureRow>();
        var labelDist = new Dictionary<string, (string BinaryClass, int Count)>(StringComparer.OrdinalIgnoreCase);
        var skipped = 0;

        foreach (var cols in rawRows)
        {
            if (cols.Length <= labelIndex)
            {
                skipped++;
                continue;
            }

            var rawLabel = cols[labelIndex].Trim();
            if (string.IsNullOrEmpty(rawLabel))
            {
                skipped++;
                continue;
            }

            var isAttack = !BenignTokens.Contains(rawLabel);
            var vec = new float[featureIndices.Count];
            for (var j = 0; j < featureIndices.Count; j++)
            {
                var idx = featureIndices[j];
                vec[j] = idx < cols.Length ? ParseSafeFloat(cols[idx]) : 0f;
            }

            var binName = isAttack ? "Attack (Positive)" : "Normal/Benign (Negative)";
            var cur = labelDist.GetValueOrDefault(rawLabel);
            labelDist[rawLabel] = (binName, cur.Count + 1);

            var row = new DynamicFeatureRow { Label = isAttack, Features = vec };
            if (isAttack) posRows.Add(row);
            else negRows.Add(row);
        }

        if (posRows.Count < 4 || negRows.Count < 4)
        {
            return CreateDatasetError(
                sourceLabel,
                $"Dữ liệu mất cân bằng quá mức hoặc chỉ có 1 lớp tại cột '{headers[labelIndex]}' (Normal: {negRows.Count}, Attack: {posRows.Count}). Cần tối thiểu 4 mẫu cho mỗi lớp để chia Train/Test.");
        }

        // Deterministic stratified split preserving attack/normal ratio
        var rng = new Random(42);
        Shuffle(posRows, rng);
        Shuffle(negRows, rng);

        var posTestCount = Math.Max(1, (int)Math.Round(posRows.Count * clampedTestFrac));
        var negTestCount = Math.Max(1, (int)Math.Round(negRows.Count * clampedTestFrac));
        posTestCount = Math.Min(posTestCount, posRows.Count - 1);
        negTestCount = Math.Min(negTestCount, negRows.Count - 1);

        var testRows = posRows.Take(posTestCount).Concat(negRows.Take(negTestCount)).ToList();
        var trainRows = posRows.Skip(posTestCount).Concat(negRows.Skip(negTestCount)).ToList();
        Shuffle(trainRows, rng);
        Shuffle(testRows, rng);

        var report = new DatasetBenchmarkReport
        {
            SourceLabel = sourceLabel,
            AnalyzedAtVn = VietnamTimeHelper.Format(DateTime.UtcNow),
            TotalRowsRead = rawRows.Count,
            UsableRowsCount = posRows.Count + negRows.Count,
            SkippedRowsCount = skipped,
            TrainRowsCount = trainRows.Count,
            TestRowsCount = testRows.Count,
            DetectedLabelColumn = headers[labelIndex],
            FeatureColumnsUsed = featureIndices.Select(i => headers[i]).ToList(),
            PositiveRowsCount = posRows.Count,
            NegativeRowsCount = negRows.Count,
            LabelDistribution = labelDist
                .Select(kv => new DatasetLabelDistributionItem
                {
                    RawLabel = kv.Key,
                    BinaryClass = kv.Value.BinaryClass,
                    Count = kv.Value.Count
                })
                .OrderByDescending(x => x.Count)
                .Take(20)
                .ToList()
        };

        var mlContext = new MLContext(seed: 42);
        var schemaDef = SchemaDefinition.Create(typeof(DynamicFeatureRow));
        schemaDef[nameof(DynamicFeatureRow.Features)].ColumnType =
            new VectorDataViewType(NumberDataViewType.Single, featureIndices.Count);

        var trainView = mlContext.Data.LoadFromEnumerable(trainRows, schemaDef);
        var testView = mlContext.Data.LoadFromEnumerable(testRows, schemaDef);

        var trainers = new TrainerSpec[]
        {
            new("SDCA Logistic Regression", true,
                ml => ml.BinaryClassification.Trainers.SdcaLogisticRegression(labelColumnName: "Label", featureColumnName: "Features")),
            new("L-BFGS Logistic Regression", true,
                ml => ml.BinaryClassification.Trainers.LbfgsLogisticRegression(labelColumnName: "Label", featureColumnName: "Features")),
            new("Linear SVM", false,
                ml => ml.BinaryClassification.Trainers.LinearSvm(labelColumnName: "Label", featureColumnName: "Features")),
            new("Averaged Perceptron", false,
                ml => ml.BinaryClassification.Trainers.AveragedPerceptron(labelColumnName: "Label", featureColumnName: "Features"))
        };

        foreach (var spec in trainers)
        {
            ct.ThrowIfCancellationRequested();
            report.ModelResults.Add(RunSingleTrainerBenchmark(mlContext, trainView, testView, testRows.Count, spec));
        }

        var best = report.ModelResults
            .Where(m => string.IsNullOrEmpty(m.ModelError))
            .OrderByDescending(m => m.F1ScorePct)
            .ThenBy(m => m.FalsePositiveRatePct)
            .ThenBy(m => m.InferenceDurationMs)
            .FirstOrDefault();

        if (best != null)
        {
            best.IsBestModel = true;
            report.BestModelName = best.AlgorithmName;
        }

        totalSw.Stop();
        report.TotalDurationMs = totalSw.ElapsedMilliseconds;
        CacheDatasetReport(report);
        return report;
    }

    private static DatasetModelBenchmarkResult RunSingleTrainerBenchmark(
        MLContext mlContext,
        IDataView trainView,
        IDataView testView,
        int testRowsCount,
        TrainerSpec spec)
    {
        var res = new DatasetModelBenchmarkResult
        {
            AlgorithmName = spec.Name,
            SupportsCalibratedAuc = spec.SupportsCalibratedAuc
        };

        try
        {
            var pipeline = mlContext.Transforms
                .NormalizeMinMax("Features")
                .Append(spec.BuildEstimator(mlContext));

            var trainSw = Stopwatch.StartNew();
            var model = pipeline.Fit(trainView);
            trainSw.Stop();
            res.TrainDurationMs = trainSw.ElapsedMilliseconds;

            var infSw = Stopwatch.StartNew();
            var predictions = model.Transform(testView);
            long tp = 0, fp = 0, tn = 0, fn = 0;
            foreach (var r in mlContext.Data.CreateEnumerable<BinaryPredictionRow>(predictions, reuseRowObject: true))
            {
                if (r.Label && r.PredictedLabel) tp++;
                else if (!r.Label && r.PredictedLabel) fp++;
                else if (!r.Label && !r.PredictedLabel) tn++;
                else fn++;
            }
            infSw.Stop();
            res.InferenceDurationMs = infSw.ElapsedMilliseconds;
            res.MicrosecondsPerSample = testRowsCount > 0
                ? Math.Round(infSw.Elapsed.TotalMilliseconds * 1000.0 / testRowsCount, 2)
                : 0;

            var total = tp + fp + tn + fn;
            var acc = total > 0 ? (tp + tn) * 100.0 / total : 0;
            var prec = tp + fp > 0 ? tp * 100.0 / (tp + fp) : 0;
            var rec = tp + fn > 0 ? tp * 100.0 / (tp + fn) : 0;
            var f1 = prec + rec > 0 ? 2.0 * prec * rec / (prec + rec) : 0;
            var fpr = fp + tn > 0 ? fp * 100.0 / (fp + tn) : 0;

            res.TruePositives = tp;
            res.FalsePositives = fp;
            res.TrueNegatives = tn;
            res.FalseNegatives = fn;
            res.AccuracyPct = Math.Round(acc, 2);
            res.PrecisionPct = Math.Round(prec, 2);
            res.RecallPct = Math.Round(rec, 2);
            res.F1ScorePct = Math.Round(f1, 2);
            res.FalsePositiveRatePct = Math.Round(fpr, 2);

            if (spec.SupportsCalibratedAuc)
            {
                var metrics = mlContext.BinaryClassification.Evaluate(predictions, labelColumnName: "Label");
                res.AucPct = double.IsNaN(metrics.AreaUnderRocCurve) ? 0 : Math.Round(metrics.AreaUnderRocCurve * 100.0, 2);
            }
            else
            {
                var metrics = mlContext.BinaryClassification.EvaluateNonCalibrated(predictions, labelColumnName: "Label");
                res.SupportsCalibratedAuc = true;
                res.AucPct = double.IsNaN(metrics.AreaUnderRocCurve) ? 0 : Math.Round(metrics.AreaUnderRocCurve * 100.0, 2);
            }
        }
        catch (Exception ex)
        {
            res.ModelError = ex.Message;
        }

        return res;
    }

    private static int ResolveLabelColumnIndex(
        string[] headers,
        List<string[]> sampleRows,
        string? labelColumnOverride,
        out string errorMessage)
    {
        errorMessage = string.Empty;
        if (!string.IsNullOrWhiteSpace(labelColumnOverride))
        {
            var wanted = labelColumnOverride.Trim();
            var idx = Array.FindIndex(headers, h => string.Equals(h, wanted, StringComparison.OrdinalIgnoreCase));
            if (idx >= 0)
            {
                return idx;
            }

            errorMessage = $"Không tìm thấy cột nhãn '{wanted}' trong CSV. Các cột có sẵn: {string.Join(", ", headers.Take(15))}.";
            return -1;
        }

        foreach (var candidate in LabelColumnCandidates)
        {
            var idx = Array.FindIndex(headers, h => string.Equals(h, candidate, StringComparison.OrdinalIgnoreCase));
            if (idx >= 0)
            {
                return idx;
            }
        }

        // Fallback: inspect last column for non-numeric or binary categorical values
        var lastIdx = headers.Length - 1;
        var distinctVals = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var row in sampleRows.Take(200))
        {
            if (lastIdx < row.Length && !string.IsNullOrWhiteSpace(row[lastIdx]))
            {
                distinctVals.Add(row[lastIdx].Trim());
            }
        }

        if (distinctVals.Count >= 2 && distinctVals.Count <= 25)
        {
            return lastIdx;
        }

        errorMessage = "Không tự nhận diện được cột Nhãn (Label). Hãy nhập tên cột nhãn cụ thể vào ô cấu hình.";
        return -1;
    }

    private static List<int> DetectNumericFeatureIndices(string[] headers, List<string[]> sampleRows, int labelIndex)
    {
        var indices = new List<int>();
        var probeCount = Math.Min(sampleRows.Count, 50);

        for (var col = 0; col < headers.Length; col++)
        {
            if (col == labelIndex || IgnoredIdentifierColumns.Contains(headers[col]))
            {
                continue;
            }

            var nonEmpty = 0;
            var numeric = 0;
            for (var r = 0; r < probeCount; r++)
            {
                var row = sampleRows[r];
                if (col >= row.Length) continue;
                var cell = row[col].Trim();
                if (string.IsNullOrEmpty(cell)) continue;
                nonEmpty++;

                if (IsNumericOrInfinityToken(cell))
                {
                    numeric++;
                }
            }

            if (nonEmpty > 0 && numeric * 1.0 / nonEmpty >= 0.7)
            {
                indices.Add(col);
            }
        }

        return indices;
    }

    private static bool IsNumericOrInfinityToken(string token)
    {
        if (token.Equals("NaN", StringComparison.OrdinalIgnoreCase)
            || token.Equals("Infinity", StringComparison.OrdinalIgnoreCase)
            || token.Equals("-Infinity", StringComparison.OrdinalIgnoreCase)
            || token.Equals("inf", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return float.TryParse(token, NumberStyles.Float, CultureInfo.InvariantCulture, out _);
    }

    private static float ParseSafeFloat(string raw)
    {
        var trimmed = raw.Trim();
        if (string.IsNullOrEmpty(trimmed)
            || trimmed.Equals("NaN", StringComparison.OrdinalIgnoreCase)
            || trimmed.Equals("Infinity", StringComparison.OrdinalIgnoreCase)
            || trimmed.Equals("-Infinity", StringComparison.OrdinalIgnoreCase)
            || trimmed.Equals("inf", StringComparison.OrdinalIgnoreCase))
        {
            return 0f;
        }

        if (float.TryParse(trimmed, NumberStyles.Float, CultureInfo.InvariantCulture, out var val) && float.IsFinite(val))
        {
            return Math.Clamp(val, -1e9f, 1e9f);
        }

        return 0f;
    }

    private static char DetectDelimiter(string headerLine)
        => !headerLine.Contains(',') && headerLine.Contains(';') ? ';' : ',';

    private static string[] ParseCsvRow(string line, char delimiter)
    {
        var result = new List<string>();
        var current = new StringBuilder();
        var inQuotes = false;

        for (var i = 0; i < line.Length; i++)
        {
            var c = line[i];
            if (c == '"')
            {
                if (inQuotes && i + 1 < line.Length && line[i + 1] == '"')
                {
                    current.Append('"');
                    i++;
                }
                else
                {
                    inQuotes = !inQuotes;
                }
            }
            else if (c == delimiter && !inQuotes)
            {
                result.Add(current.ToString());
                current.Clear();
            }
            else
            {
                current.Append(c);
            }
        }

        result.Add(current.ToString());
        return result.ToArray();
    }

    private static void Shuffle<T>(List<T> list, Random rng)
    {
        for (var i = list.Count - 1; i > 0; i--)
        {
            var j = rng.Next(i + 1);
            (list[i], list[j]) = (list[j], list[i]);
        }
    }

    private void CacheDatasetReport(DatasetBenchmarkReport report)
    {
        _datasetReportCache[report.ReportId] = report;
        _cacheOrder.Enqueue(report.ReportId);
        while (_cacheOrder.Count > 5 && _cacheOrder.TryDequeue(out var oldId))
        {
            _datasetReportCache.TryRemove(oldId, out _);
        }
    }

    private static DatasetBenchmarkReport CreateDatasetError(string sourceLabel, string errorMessage) => new()
    {
        SourceLabel = sourceLabel,
        AnalyzedAtVn = VietnamTimeHelper.Format(DateTime.UtcNow),
        ErrorMessage = errorMessage
    };

    private static string CsvCell(string? value)
    {
        var safe = value ?? string.Empty;
        if (safe.Length > 1 && (safe[0] == '=' || safe[0] == '+' || safe[0] == '@' || safe[0] == '-'))
        {
            safe = "'" + safe;
        }
        return "\"" + safe.Replace("\"", "\"\"") + "\"";
    }

    private static byte[] EncodeUtf8Bom(string content)
    {
        var preamble = Encoding.UTF8.GetPreamble();
        var body = Encoding.UTF8.GetBytes(content);
        var result = new byte[preamble.Length + body.Length];
        Buffer.BlockCopy(preamble, 0, result, 0, preamble.Length);
        Buffer.BlockCopy(body, 0, result, preamble.Length, body.Length);
        return result;
    }
}
