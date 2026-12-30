using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using Microsoft.EntityFrameworkCore;
using SchoolNetMonitor.Web.Data;
using SchoolNetMonitor.Web.Models;

namespace SchoolNetMonitor.Web.Services;

public class ProbeRunSummary
{
    public int CheckedCount { get; set; }
    public List<(IncidentAlert Alert, NetworkNode Node)> NewAlerts { get; } = new();
    public List<NetworkNode> RecoveredNodes { get; } = new();
}

public class NetworkProbeService
{
    private static readonly TimeSpan RetentionCleanupInterval = TimeSpan.FromMinutes(30);
    private const int MaxRetainedSyslogEvents = 5000;
    private static long _lastCleanupTicksUtc;

    private readonly AppDbContext _db;
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly ThresholdSettingsService _thresholdService;
    private readonly AnomalyDetectionService _anomalyService;
    private readonly RootCauseCorrelationService _correlationService;
    private readonly MaintenanceWindowService _maintenanceService;
    private readonly SnmpMonitorService? _snmpService;

    public NetworkProbeService(
        AppDbContext db,
        IHttpClientFactory httpClientFactory,
        ThresholdSettingsService thresholdService,
        AnomalyDetectionService anomalyService,
        RootCauseCorrelationService correlationService,
        MaintenanceWindowService maintenanceService,
        SnmpMonitorService? snmpService = null)
    {
        _db = db;
        _httpClientFactory = httpClientFactory;
        _thresholdService = thresholdService;
        _anomalyService = anomalyService;
        _correlationService = correlationService;
        _maintenanceService = maintenanceService;
        _snmpService = snmpService;
    }

    public async Task<ProbeRunSummary> ProbeAllEnabledNodesAsync(CancellationToken ct = default)
    {
        var summary = new ProbeRunSummary();
        var nodes = await _db.NetworkNodes
            .Include(n => n.ParentNode)
            .Include(n => n.Zone)
            .Where(n => n.IsEnabled)
            .ToListAsync(ct);

        if (nodes.Count == 0)
        {
            return summary;
        }

        var settings = _thresholdService.GetSettings();
        var timeoutMs = settings.ProbeTimeoutMs;
        var warningLatencyMs = settings.WarningLatencyMs;

        var recentHistoryRaw = await _db.MetricRecords
            .AsNoTracking()
            .Where(m => m.IsReachable)
            .OrderByDescending(m => m.CheckedAt)
            .Take(nodes.Count * 20)
            .Select(m => new { m.NodeId, m.CheckedAt, m.LatencyMs })
            .ToListAsync(ct);

        var historyByNode = recentHistoryRaw
            .GroupBy(m => m.NodeId)
            .ToDictionary(
                g => g.Key,
                g => g.OrderBy(x => x.CheckedAt).Select(x => x.LatencyMs).TakeLast(20).ToList());

        using var probeGate = new SemaphoreSlim(24);
        var probeTasks = nodes.Select(async node =>
        {
            await probeGate.WaitAsync(ct);
            try
            {
                var result = await ProbeSingleNodeAsync(node, timeoutMs, ct);
                return (Node: node, Result: result);
            }
            finally
            {
                probeGate.Release();
            }
        });

        var outcomes = await Task.WhenAll(probeTasks);
        var now = DateTime.UtcNow;

        var mlResults = new Dictionary<int, SpikeDetectionOutcome>();
        foreach (var (node, result) in outcomes)
        {
            if (result.IsReachable)
            {
                var history = historyByNode.GetValueOrDefault(node.Id) ?? new List<double>();
                var spikeOutcome = _anomalyService.DetectLatencySpike(history, result.LatencyMs);
                mlResults[node.Id] = spikeOutcome;

                node.Status = (result.LatencyMs >= warningLatencyMs || spikeOutcome.IsSpike || result.HasPacketLoss)
                    ? NodeStatus.Warning
                    : NodeStatus.Online;
            }
            else
            {
                node.Status = NodeStatus.Offline;
            }

            node.LastLatencyMs = result.IsReachable ? Math.Round(result.LatencyMs, 2) : null;
            node.LastCheckedAt = now;

            _db.MetricRecords.Add(new MetricRecord
            {
                NodeId = node.Id,
                CheckedAt = now,
                IsReachable = result.IsReachable,
                LatencyMs = Math.Round(result.LatencyMs, 2),
                StatusMessage = result.Message
            });
        }

        var correlation = _correlationService.CorrelateOfflineNodes(nodes);

        var openInfraAlerts = await _db.IncidentAlerts
            .Where(a => !a.IsResolved
                        && !a.Title.StartsWith("[An ninh]")
                        && !a.Title.StartsWith("[Băng thông]")
                        && !a.Title.StartsWith("[LAN/ARP]")
                        && !a.Title.StartsWith("[USB Guard]")
                        && !a.Title.StartsWith("[Wi-Fi Radar]")
                        && !a.Title.StartsWith("[LabAgent]"))
            .ToListAsync(ct);

        foreach (var (node, result) in outcomes)
        {
            var mlOutcome = mlResults.GetValueOrDefault(node.Id);
            if (result.IsReachable && mlOutcome != null)
            {
                _db.AnomalyEvaluationLogs.Add(new AnomalyEvaluationLog
                {
                    CheckedAt = now,
                    NodeName = node.Name,
                    LatencyMs = Math.Round(result.LatencyMs, 2),
                    StaticThresholdAlert = result.LatencyMs >= warningLatencyMs,
                    MlSpikeAlert = mlOutcome.IsSpike,
                    MlPValue = mlOutcome.PValue,
                    MlScore = mlOutcome.Score,
                    DetectionMethod = mlOutcome.MethodUsed,
                    RawOfflineCount = correlation.RawOfflineCount,
                    SuppressedNoiseCount = correlation.SuppressedNoiseCount
                });
            }

            if (_maintenanceService.IsNodeUnderMaintenance(node, now, out _))
            {
                // Trong cửa sổ bảo trì: vẫn ghi Metric/SLA nhưng tạm không sinh cảnh báo giả hay bắn Telegram.
                continue;
            }

            SyncNodeAlert(node, result.Message, result.HasPacketLoss, warningLatencyMs, mlOutcome, correlation, openInfraAlerts, now, summary);
        }

        await UpsertDailySlaSummariesAsync(outcomes, summary.NewAlerts, now, ct);

        await _db.SaveChangesAsync(ct);

        await RunPeriodicRetentionCleanupAsync(now, ct);

        summary.CheckedCount = nodes.Count;
        return summary;
    }

    private async Task RunPeriodicRetentionCleanupAsync(DateTime nowUtc, CancellationToken ct)
    {
        var lastTicks = Interlocked.Read(ref _lastCleanupTicksUtc);
        if (lastTicks > 0 && (nowUtc.Ticks - lastTicks) < RetentionCleanupInterval.Ticks)
        {
            return;
        }

        if (Interlocked.CompareExchange(ref _lastCleanupTicksUtc, nowUtc.Ticks, lastTicks) != lastTicks)
        {
            return;
        }

        var cutoff24h = nowUtc.AddHours(-24);
        await _db.MetricRecords.Where(m => m.CheckedAt < cutoff24h).ExecuteDeleteAsync(ct);
        await _db.AnomalyEvaluationLogs.Where(e => e.CheckedAt < cutoff24h).ExecuteDeleteAsync(ct);

        var slaCutoffDate = VietnamTimeHelper.NowVietnam().AddDays(-90).ToString("yyyy-MM-dd");
        await _db.DailySlaSummaries.Where(s => string.Compare(s.DateVn, slaCutoffDate) < 0).ExecuteDeleteAsync(ct);

        // Giữ gọn lịch sử sự cố đã đóng (30 ngày) và tối đa 5.000 sự kiện Syslog gần nhất
        var alertCutoff30d = nowUtc.AddDays(-30);
        await _db.IncidentAlerts.Where(a => a.IsResolved && a.CreatedAt < alertCutoff30d).ExecuteDeleteAsync(ct);

        var syslogThresholdId = await _db.SyslogEvents
            .AsNoTracking()
            .OrderByDescending(e => e.Id)
            .Skip(MaxRetainedSyslogEvents)
            .Select(e => (int?)e.Id)
            .FirstOrDefaultAsync(ct);
        if (syslogThresholdId.HasValue)
        {
            await _db.SyslogEvents.Where(e => e.Id <= syslogThresholdId.Value).ExecuteDeleteAsync(ct);
        }
    }

    private async Task UpsertDailySlaSummariesAsync(
        (NetworkNode Node, (bool IsReachable, double LatencyMs, bool HasPacketLoss, string Message) Result)[] outcomes,
        List<(IncidentAlert Alert, NetworkNode Node)> newAlerts,
        DateTime nowUtc,
        CancellationToken ct)
    {
        var todayVn = VietnamTimeHelper.Format(nowUtc, "yyyy-MM-dd");
        var todayMap = await _db.DailySlaSummaries
            .Where(s => s.DateVn == todayVn)
            .ToDictionaryAsync(s => s.NodeId, ct);

        var newAlertsByNode = newAlerts
            .GroupBy(x => x.Node.Id)
            .ToDictionary(g => g.Key, g => g.Count());

        foreach (var (node, result) in outcomes)
        {
            if (!todayMap.TryGetValue(node.Id, out var row))
            {
                row = new DailySlaSummary
                {
                    DateVn = todayVn,
                    NodeId = node.Id,
                    NodeName = node.Name,
                    ZoneName = node.Zone?.Name ?? "Chưa phân vùng"
                };
                _db.DailySlaSummaries.Add(row);
                todayMap[node.Id] = row;
            }
            else
            {
                row.NodeName = node.Name;
                row.ZoneName = node.Zone?.Name ?? row.ZoneName;
            }

            row.TotalChecks++;
            if (result.IsReachable)
            {
                var lat = Math.Round(result.LatencyMs, 2);
                row.SuccessfulChecks++;
                row.LatencySumMs = Math.Round(row.LatencySumMs + lat, 2);
                row.LatencySamples++;
                if (lat > row.MaxLatencyMs)
                {
                    row.MaxLatencyMs = lat;
                }
            }
            else
            {
                row.FailedChecks++;
            }

            if (newAlertsByNode.TryGetValue(node.Id, out var addedAlerts))
            {
                row.NewIncidentsCount += addedAlerts;
            }
        }
    }

    private void SyncNodeAlert(
        NetworkNode node,
        string detailMessage,
        bool hasPacketLoss,
        double warningLatencyMs,
        SpikeDetectionOutcome? mlOutcome,
        RootCauseCorrelationResult correlation,
        List<IncidentAlert> openAlerts,
        DateTime now,
        ProbeRunSummary summary)
    {
        var existingAlert = openAlerts.FirstOrDefault(a => a.NodeId == node.Id);

        if (node.Status == NodeStatus.Online)
        {
            if (existingAlert != null)
            {
                existingAlert.IsResolved = true;
                existingAlert.ResolvedAt = now;
                summary.RecoveredNodes.Add(node);
            }
            return;
        }

        if (node.Status == NodeStatus.Offline && !correlation.RootOfflineNodeIds.Contains(node.Id))
        {
            if (existingAlert != null)
            {
                existingAlert.IsResolved = true;
                existingAlert.ResolvedAt = now;
            }
            return;
        }

        if (node.Status == NodeStatus.Offline)
        {
            var impactedChildren = correlation.ImpactedChildrenByRootId.GetValueOrDefault(node.Id) ?? new List<NetworkNode>();
            var childNames = string.Join(", ", impactedChildren.Select(c => c.Name));
            var rootHint = impactedChildren.Count > 0
                ? $"[Root Cause] Lỗi gốc tại '{node.Name}' khiến {impactedChildren.Count} đích phụ thuộc mất kết nối theo ({childNames})."
                : $"Sự cố trực tiếp tại '{node.Name}' ({detailMessage}).";

            if (existingAlert != null)
            {
                existingAlert.RootCauseHint = rootHint;
                existingAlert.OccurrenceCount++;
                existingAlert.LastSeenAt = now;
                return;
            }

            var actionHint = node.HostAddress.StartsWith("http", StringComparison.OrdinalIgnoreCase)
                ? $"Kiểm tra dịch vụ web/SSL tại {node.HostAddress} hoặc kết nối Internet."
                : node.Port.HasValue
                    ? $"Kiểm tra dịch vụ trên cổng {node.Port} tại {node.HostAddress} hoặc tường lửa."
                    : $"Kiểm tra nguồn thiết bị, Wi-Fi/cáp mạng hoặc định tuyến tới {node.HostAddress}.";

            var titlePrefix = impactedChildren.Count > 0 ? "[Root Cause] " : string.Empty;
            var newAlert = new IncidentAlert
            {
                NodeId = node.Id,
                Title = $"{titlePrefix}Mất kết nối tới {node.Name}",
                Severity = AlertSeverity.Critical,
                RootCauseHint = rootHint,
                SuggestedAction = actionHint,
                CreatedAt = now
            };

            _db.IncidentAlerts.Add(newAlert);
            openAlerts.Add(newAlert);
            summary.NewAlerts.Add((newAlert, node));
            return;
        }

        if (existingAlert != null)
        {
            existingAlert.OccurrenceCount++;
            existingAlert.LastSeenAt = now;
            return;
        }

        var isMlTriggered = mlOutcome?.IsSpike == true;
        var warningTitle = hasPacketLoss
            ? $"Mất gói tin (Packet Loss) tới {node.Name}"
            : isMlTriggered
                ? $"[AI ML.NET] Đột biến độ trễ bất thường tại {node.Name}"
                : $"Độ trễ cao bất thường tại {node.Name}";

        var warningHint = hasPacketLoss
            ? $"Phát hiện rớt gói tin khi ping tới {node.HostAddress} ({detailMessage})."
            : isMlTriggered
                ? $"Thuật toán {mlOutcome!.MethodUsed} phát hiện độ trễ tăng vọt ({node.LastLatencyMs} ms, P-Value = {mlOutcome.PValue}, Score = {mlOutcome.Score})."
                : $"Độ trễ hiện tại ({node.LastLatencyMs} ms) vượt ngưỡng cài đặt {warningLatencyMs} ms.";

        var warningAlert = new IncidentAlert
        {
            NodeId = node.Id,
            Title = warningTitle,
            Severity = AlertSeverity.Warning,
            RootCauseHint = warningHint,
            SuggestedAction = $"Kiểm tra chất lượng sóng Wi-Fi, băng thông hoặc tải xử lý tại {node.HostAddress}.",
            CreatedAt = now
        };

        _db.IncidentAlerts.Add(warningAlert);
        openAlerts.Add(warningAlert);
        summary.NewAlerts.Add((warningAlert, node));
    }

    private async Task<(bool IsReachable, double LatencyMs, bool HasPacketLoss, string Message)> ProbeSingleNodeAsync(
        NetworkNode node,
        int timeoutMs,
        CancellationToken ct)
    {
        if (node.SnmpEnabled && _snmpService != null)
        {
            var snmpRes = await _snmpService.ProbeQuickSystemAsync(node.HostAddress, node.SnmpPort, node.SnmpCommunity, timeoutMs, ct);
            if (snmpRes.IsReachable)
            {
                return (true, snmpRes.LatencyMs, false, snmpRes.Message);
            }

            // Fallback to ICMP if SNMP agent port temporarily unavailable on localhost before HostedService boots
            if (node.HostAddress == "127.0.0.1" && node.SnmpPort == 1161)
            {
                return await ProbeIcmpPingAsync(node.HostAddress, timeoutMs);
            }
            return (false, snmpRes.LatencyMs, true, snmpRes.Message);
        }

        if (node.HostAddress.StartsWith("http://", StringComparison.OrdinalIgnoreCase)
            || node.HostAddress.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            return await ProbeHttpEndpointAsync(node.HostAddress, timeoutMs, ct);
        }

        if (node.Port.HasValue)
        {
            return await ProbeTcpPortAsync(node.HostAddress, node.Port.Value, timeoutMs, ct);
        }

        return await ProbeIcmpPingAsync(node.HostAddress, timeoutMs);
    }

    private async Task<(bool IsReachable, double LatencyMs, bool HasPacketLoss, string Message)> ProbeHttpEndpointAsync(
        string url,
        int timeoutMs,
        CancellationToken ct)
    {
        var sw = Stopwatch.StartNew();
        try
        {
            var client = _httpClientFactory.CreateClient();
            client.Timeout = TimeSpan.FromMilliseconds(Math.Max(timeoutMs, 1500));
            using var response = await client.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct);
            sw.Stop();

            if (response.IsSuccessStatusCode)
            {
                return (true, sw.Elapsed.TotalMilliseconds, false, $"HTTP {(int)response.StatusCode} OK");
            }

            return (false, sw.Elapsed.TotalMilliseconds, false, $"HTTP lỗi {(int)response.StatusCode} ({response.ReasonPhrase})");
        }
        catch (Exception ex)
        {
            sw.Stop();
            return (false, sw.Elapsed.TotalMilliseconds, false, $"HTTP lỗi ({ex.GetType().Name})");
        }
    }

    private static async Task<(bool IsReachable, double LatencyMs, bool HasPacketLoss, string Message)> ProbeTcpPortAsync(
        string host,
        int port,
        int timeoutMs,
        CancellationToken ct)
    {
        var sw = Stopwatch.StartNew();
        try
        {
            using var client = new TcpClient();
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(timeoutMs);

            await client.ConnectAsync(host, port, timeoutCts.Token);
            sw.Stop();
            return (true, sw.Elapsed.TotalMilliseconds, false, $"TCP:{port} phản hồi OK");
        }
        catch (Exception ex)
        {
            sw.Stop();
            return (false, sw.Elapsed.TotalMilliseconds, false, $"TCP:{port} lỗi ({ex.GetType().Name})");
        }
    }

    private static async Task<(bool IsReachable, double LatencyMs, bool HasPacketLoss, string Message)> ProbeIcmpPingAsync(
        string host,
        int timeoutMs)
    {
        try
        {
            using var ping = new Ping();
            var firstTimeout = Math.Clamp(timeoutMs, 400, 1200);
            var firstReply = await ping.SendPingAsync(host, firstTimeout);
            if (firstReply.Status == IPStatus.Success)
            {
                return (true, firstReply.RoundtripTime, false, "ICMP Ping OK (0% loss)");
            }

            // Gói đầu rớt/timeout: bắn thêm 1 gói xác nhận nhanh để tránh báo giả mất mạng do rớt 1 nhịp sóng Wi-Fi
            var retryTimeout = Math.Clamp(timeoutMs / 2, 350, 900);
            var secondReply = await ping.SendPingAsync(host, retryTimeout);
            if (secondReply.Status == IPStatus.Success)
            {
                return (true, secondReply.RoundtripTime, true, "ICMP Ping rớt 1/2 gói (50% loss)");
            }

            return (false, firstTimeout, true, $"Ping thất bại: {secondReply.Status}");
        }
        catch (Exception ex)
        {
            return (false, timeoutMs, true, $"Ping lỗi: {ex.Message}");
        }
    }
}
