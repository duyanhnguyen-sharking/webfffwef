using System.Diagnostics;
using Microsoft.AspNetCore.SignalR;
using Microsoft.EntityFrameworkCore;
using SchoolNetMonitor.Web.Data;
using SchoolNetMonitor.Web.Hubs;
using SchoolNetMonitor.Web.Models;

namespace SchoolNetMonitor.Web.Services;

public class MonitoringCycleService
{
    private readonly AppDbContext _db;
    private readonly NetworkProbeService _probeService;
    private readonly RealNetworkInspectorService _inspectorService;
    private readonly AnomalyDetectionService _anomalyService;
    private readonly TelegramAlertService _telegramService;
    private readonly MonitoringStateService _stateService;
    private readonly ThresholdSettingsService _thresholdService;
    private readonly MaintenanceWindowService _maintenanceService;
    private readonly IHubContext<MonitoringHub> _hubContext;
    private readonly SecurityWatchdogService? _watchdogService;
    private readonly UsbHardwareGuardService? _usbGuardService;
    private readonly WifiRadarService? _wifiRadarService;
    private readonly LabAgentService? _labAgentService;

    public MonitoringCycleService(
        AppDbContext db,
        NetworkProbeService probeService,
        RealNetworkInspectorService inspectorService,
        AnomalyDetectionService anomalyService,
        TelegramAlertService telegramService,
        MonitoringStateService stateService,
        ThresholdSettingsService thresholdService,
        MaintenanceWindowService maintenanceService,
        IHubContext<MonitoringHub> hubContext,
        SecurityWatchdogService? watchdogService = null,
        UsbHardwareGuardService? usbGuardService = null,
        WifiRadarService? wifiRadarService = null,
        LabAgentService? labAgentService = null)
    {
        _db = db;
        _probeService = probeService;
        _inspectorService = inspectorService;
        _anomalyService = anomalyService;
        _telegramService = telegramService;
        _stateService = stateService;
        _thresholdService = thresholdService;
        _maintenanceService = maintenanceService;
        _hubContext = hubContext;
        _watchdogService = watchdogService;
        _usbGuardService = usbGuardService;
        _wifiRadarService = wifiRadarService;
        _labAgentService = labAgentService;
    }

    public async Task<int> ExecuteCycleAsync(CancellationToken ct = default)
    {
        var sw = Stopwatch.StartNew();
        var summary = await _probeService.ProbeAllEnabledNodesAsync(ct);

        var traffic = _inspectorService.GetTrafficOverview(includePortGroups: false);
        await SyncRealTcpSecurityAlertsAsync(traffic, summary, ct);

        foreach (var (alert, node) in summary.NewAlerts)
        {
            await _telegramService.NotifyNewAlertAsync(alert, node, ct);
        }

        foreach (var recoveredNode in summary.RecoveredNodes)
        {
            await _telegramService.NotifyRecoveredAsync(recoveredNode, ct);
        }

        sw.Stop();
        _stateService.RecordCyclePerformance(sw.Elapsed.TotalMilliseconds);

        var snapshot = await BuildSnapshotAsync(traffic, ct);
        await _hubContext.Clients.All.SendAsync("ReceiveNetworkUpdate", snapshot, ct);
        _stateService.PublishSnapshot(snapshot);

        return summary.CheckedCount;
    }

    private async Task SyncRealTcpSecurityAlertsAsync(
        TrafficOverviewViewModel traffic,
        ProbeRunSummary summary,
        CancellationToken ct)
    {
        var hostNode = await _db.NetworkNodes.FirstOrDefaultAsync(n => n.HostAddress == "127.0.0.1", ct)
            ?? await _db.NetworkNodes.FirstOrDefaultAsync(ct);
        if (hostNode == null)
        {
            return;
        }

        if (_maintenanceService.IsAllNetworkUnderMaintenance())
        {
            return;
        }

        var findings = _anomalyService.AnalyzeRealTcpTraffic(traffic);
        var activePrefixes = findings.Select(f => f.Title.Split('(')[0].Trim()).ToList();

        var openSecurityAlerts = await _db.IncidentAlerts
            .Where(a => !a.IsResolved && (a.Title.StartsWith("[An ninh]") || a.Title.StartsWith("[Băng thông]")))
            .ToListAsync(ct);

        var now = DateTime.UtcNow;

        foreach (var open in openSecurityAlerts)
        {
            var stillActive = activePrefixes.Any(p => open.Title.StartsWith(p, StringComparison.Ordinal));
            if (!stillActive)
            {
                open.IsResolved = true;
                open.ResolvedAt = now;
            }
        }

        foreach (var finding in findings)
        {
            var prefix = finding.Title.Split('(')[0].Trim();
            var existingSec = openSecurityAlerts.FirstOrDefault(a => a.Title.StartsWith(prefix, StringComparison.Ordinal));
            if (existingSec != null)
            {
                existingSec.Title = finding.Title;
                existingSec.RootCauseHint = finding.RootCauseHint;
                existingSec.OccurrenceCount++;
                existingSec.LastSeenAt = now;
                continue;
            }

            var newAlert = new IncidentAlert
            {
                NodeId = hostNode.Id,
                Title = finding.Title,
                Severity = finding.Severity,
                RootCauseHint = finding.RootCauseHint,
                SuggestedAction = finding.SuggestedAction,
                CreatedAt = now
            };

            _db.IncidentAlerts.Add(newAlert);
            summary.NewAlerts.Add((newAlert, hostNode));
        }

        await _db.SaveChangesAsync(ct);
    }

    public Task<DashboardSnapshotDto> BuildSnapshotAsync(CancellationToken ct = default)
    {
        var traffic = _inspectorService.GetTrafficOverview(includePortGroups: false);
        return BuildSnapshotAsync(traffic, ct);
    }

    private async Task<DashboardSnapshotDto> BuildSnapshotAsync(
        TrafficOverviewViewModel traffic,
        CancellationToken ct)
    {
        var zones = await _db.NetworkZones
            .Include(z => z.Nodes)
            .OrderBy(z => z.Id)
            .ToListAsync(ct);

        var nodes = await _db.NetworkNodes
            .Include(n => n.Zone)
            .Include(n => n.ParentNode)
            .OrderBy(n => n.ZoneId)
            .ThenBy(n => n.Id)
            .ToListAsync(ct);

        var recentAlerts = await _db.IncidentAlerts
            .OrderByDescending(a => a.CreatedAt)
            .Take(8)
            .ToListAsync(ct);

        var onlineLatencies = nodes
            .Where(n => n.LastLatencyMs.HasValue)
            .Select(n => n.LastLatencyMs!.Value)
            .ToList();

        var nowUtc = DateTime.UtcNow;
        var activeMaint = _maintenanceService.GetActiveWindows(nowUtc);
        var chart = await BuildLatencyChartAsync(nodes, ct);
        var (cpuPct, memMb, lastCycleMs, _) = _stateService.GetRuntimeMetrics();
        var (riskScore, riskLevel, secBonus, arpStatus, usbStatus, wifiStatus) = CalculateRiskScore(nodes, traffic, nowUtc);

        var latestMetrics = await _db.MetricRecords
            .Include(m => m.Node)
            .OrderByDescending(m => m.CheckedAt)
            .Take(12)
            .ToListAsync(ct);

        var liveLogs = BuildLiveEventLogs(latestMetrics, traffic);

        return new DashboardSnapshotDto
        {
            UpdatedAtVn = VietnamTimeHelper.Format(DateTime.UtcNow),
            AutoScanEnabled = _stateService.AutoScanEnabled,
            ScanIntervalSeconds = _thresholdService.GetSettings().ScanIntervalSeconds,
            TotalNodes = nodes.Count,
            OnlineNodes = nodes.Count(n => n.Status == NodeStatus.Online),
            WarningNodes = nodes.Count(n => n.Status == NodeStatus.Warning),
            OfflineNodes = nodes.Count(n => n.Status == NodeStatus.Offline),
            ActiveAlertsCount = await _db.IncidentAlerts.CountAsync(a => !a.IsResolved, ct),
            ActiveMaintenanceCount = activeMaint.Count,
            ActiveMaintenanceSummary = activeMaint.Count > 0
                ? string.Join(" | ", activeMaint.Take(2).Select(w => $"{w.Title} (đến {w.EndAtVn})"))
                : string.Empty,
            AverageLatencyMs = onlineLatencies.Count > 0 ? Math.Round(onlineLatencies.Average(), 1) : 0,
            RiskScore = riskScore,
            RiskLevel = riskLevel,
            SecurityRiskBonus = secBonus,
            ArpGuardStatus = arpStatus,
            UsbGuardStatus = usbStatus,
            WifiRadarStatus = wifiStatus,
            ProcessCpuPercent = cpuPct,
            ProcessMemoryMb = memMb,
            LastCycleMs = lastCycleMs,
            ActiveInterfaceName = traffic.Profile.InterfaceName,
            LocalIpAddress = traffic.Profile.LocalIpAddress,
            GatewayIp = traffic.Profile.GatewayIp,
            DownloadKBps = traffic.TotalDownloadKBps,
            UploadKBps = traffic.TotalUploadKBps,
            ActiveTcpConnections = traffic.TotalActiveTcpConnections,
            Zones = zones.Select(z => new ZoneSummaryDto
            {
                Id = z.Id,
                Code = z.Code,
                Name = z.Name,
                SubnetCidr = z.SubnetCidr,
                TotalCount = z.Nodes.Count,
                OnlineCount = z.Nodes.Count(n => n.Status == NodeStatus.Online),
                OfflineCount = z.Nodes.Count(n => n.Status == NodeStatus.Offline)
            }).ToList(),
            Nodes = nodes.Select(n =>
            {
                var inMaint = _maintenanceService.IsNodeUnderMaintenance(n, nowUtc, out _);
                return new NodeSummaryDto
                {
                    Id = n.Id,
                    ParentId = n.ParentNodeId,
                    NodeType = n.Type.ToString(),
                    ZoneCode = n.Zone?.Code ?? string.Empty,
                    Name = n.Name,
                    ParentName = n.ParentNode?.Name ?? string.Empty,
                    ZoneName = n.Zone?.Name ?? string.Empty,
                    EndpointDisplay = n.SnmpEnabled
                        ? $"{n.HostAddress}:{n.SnmpPort} (SNMPv2c)"
                        : n.HostAddress.StartsWith("http", StringComparison.OrdinalIgnoreCase)
                            ? n.HostAddress
                            : n.Port.HasValue ? $"{n.HostAddress}:{n.Port}" : $"{n.HostAddress} (ICMP)",
                    Status = !n.IsEnabled ? "Paused" : (inMaint ? "Maintenance" : n.Status.ToString()),
                    StatusLabel = !n.IsEnabled ? "Tạm tắt" : inMaint ? "Đang bảo trì" : n.Status switch
                    {
                        NodeStatus.Online => "Hoạt động",
                        NodeStatus.Warning => "Cảnh báo / Trễ cao",
                        NodeStatus.Offline => "Mất kết nối",
                        _ => "Chưa kiểm tra"
                    },
                    InMaintenance = inMaint,
                    LastLatencyMs = n.IsEnabled ? n.LastLatencyMs : null,
                    LastCheckedAtVn = n.LastCheckedAt.HasValue
                        ? VietnamTimeHelper.Format(n.LastCheckedAt.Value)
                        : "Chưa chạy"
                };
            }).ToList(),
            RecentAlerts = recentAlerts.Select(a => new AlertSummaryDto
            {
                Id = a.Id,
                CreatedAtVn = VietnamTimeHelper.Format(a.CreatedAt),
                LastSeenAtVn = VietnamTimeHelper.Format(a.LastSeenAt > a.CreatedAt ? a.LastSeenAt : a.CreatedAt),
                OccurrenceCount = Math.Max(1, a.OccurrenceCount),
                Severity = a.Severity.ToString(),
                Title = a.Title,
                RootCauseHint = a.RootCauseHint,
                IsResolved = a.IsResolved
            }).ToList(),
            TopRemotePeers = traffic.TopRemotePeers.Take(5).ToList(),
            LiveEventLogs = liveLogs,
            LatencyChart = chart
        };
    }

    private (int Score, string Level, int SecurityBonus, string ArpStatus, string UsbStatus, string WifiStatus) CalculateRiskScore(
        List<NetworkNode> nodes,
        TrafficOverviewViewModel traffic,
        DateTime nowUtc)
    {
        var score = 0;
        var enabledNodes = nodes
            .Where(n => n.IsEnabled && !_maintenanceService.IsNodeUnderMaintenance(n, nowUtc, out _))
            .ToList();

        if (enabledNodes.Any(n => n.Type == NodeType.Gateway && n.Status == NodeStatus.Offline))
        {
            score += 40;
        }

        var otherOfflineCount = enabledNodes.Count(n => n.Type != NodeType.Gateway && n.Status == NodeStatus.Offline);
        score += Math.Min(40, otherOfflineCount * 20);

        var warningCount = enabledNodes.Count(n => n.Status == NodeStatus.Warning);
        score += Math.Min(30, warningCount * 15);

        if (traffic.TopRemotePeers.Any(p => p.IsSuspicious))
        {
            score += 25;
        }

        // Liên thông điểm rủi ro từ 3 lớp bảo vệ mới: ARP 2A/2B, USB Guard, Wi-Fi Radar
        var secBonus = 0;
        var arpStatus = "An toàn";
        var usbStatus = "An toàn";
        var wifiStatus = "An toàn";

        var lanResult = _watchdogService?.GetState()?.LanResult;
        if (lanResult != null)
        {
            var hasArpCritical = lanResult.DuplicateMacMitmCount > 0
                || lanResult.MacChangedCount > 0
                || lanResult.BannedDetectedCount > 0
                || lanResult.GatewayStatus.Contains("ĐỔI MAC", StringComparison.OrdinalIgnoreCase)
                || lanResult.Findings.Any(f => string.Equals(f.Severity, "Critical", StringComparison.OrdinalIgnoreCase));

            if (hasArpCritical)
            {
                secBonus += 35;
                arpStatus = "Nguy cấp";
            }
            else if (lanResult.RogueCount > 0 || string.Equals(lanResult.Status, "Warning", StringComparison.OrdinalIgnoreCase))
            {
                secBonus += 10;
                arpStatus = "Cảnh báo";
            }
        }

        var usbResult = _usbGuardService?.GetState()?.LastResult;
        if (usbResult != null)
        {
            var hasUsbCritical = string.Equals(usbResult.Status, "Critical", StringComparison.OrdinalIgnoreCase)
                || usbResult.Findings.Any(f => string.Equals(f.Severity, "Critical", StringComparison.OrdinalIgnoreCase));

            if (hasUsbCritical)
            {
                secBonus += 25;
                usbStatus = "Nguy cấp";
            }
            else if (string.Equals(usbResult.Status, "Warning", StringComparison.OrdinalIgnoreCase) || usbResult.RogueCount > 0)
            {
                secBonus += 10;
                usbStatus = "Cảnh báo";
            }
        }

        var wifiResult = _wifiRadarService?.GetState()?.LastResult;
        if (wifiResult != null)
        {
            var hasWifiCritical = string.Equals(wifiResult.Status, "Critical", StringComparison.OrdinalIgnoreCase)
                || wifiResult.EvilTwinCount > 0
                || wifiResult.Findings.Any(f => string.Equals(f.Severity, "Critical", StringComparison.OrdinalIgnoreCase));

            if (hasWifiCritical)
            {
                secBonus += 30;
                wifiStatus = "Nguy cấp";
            }
            else if (string.Equals(wifiResult.Status, "Warning", StringComparison.OrdinalIgnoreCase) || wifiResult.HotspotCount > 0)
            {
                secBonus += 10;
                wifiStatus = "Cảnh báo";
            }
        }

        if (_labAgentService != null && _labAgentService.GetActiveViolationCount() > 0)
        {
            secBonus += 30;
            usbStatus = "Nguy cấp";
        }

        score = Math.Clamp(score + secBonus, 0, 100);
        var level = score switch
        {
            >= 75 => "Nguy cấp",
            >= 50 => "Cảnh báo cao",
            >= 20 => "Theo dõi",
            _ => "An toàn"
        };

        return (score, level, secBonus, arpStatus, usbStatus, wifiStatus);
    }

    private static List<string> BuildLiveEventLogs(List<MetricRecord> latestMetrics, TrafficOverviewViewModel traffic)
    {
        var logs = new List<string>();

        foreach (var m in latestMetrics)
        {
            var tag = m.IsReachable ? "OK" : "DOWN";
            var latencyPart = m.IsReachable ? $"{m.LatencyMs} ms" : "TIMEOUT";
            var ts = VietnamTimeHelper.Format(m.CheckedAt, "HH:mm:ss");
            logs.Add($"[{ts}] [{tag}] {m.Node?.Name} -> {latencyPart} | {m.StatusMessage}");
        }

        foreach (var peer in traffic.TopRemotePeers.Take(3))
        {
            var tag = peer.IsSuspicious ? "WARN-TCP" : "TCP";
            logs.Add($"[LIVE] [{tag}] Peer {peer.RemoteAddress} -> {peer.ConnectionCount} conn (Ports: {peer.PortsSample})");
        }

        return logs;
    }

    private async Task<LatencyChartDto> BuildLatencyChartAsync(List<NetworkNode> nodes, CancellationToken ct)
    {
        var recentTimes = await _db.MetricRecords
            .AsNoTracking()
            .Select(m => m.CheckedAt)
            .Distinct()
            .OrderByDescending(t => t)
            .Take(15)
            .ToListAsync(ct);

        recentTimes.Reverse();
        var chart = new LatencyChartDto
        {
            Labels = recentTimes.Select(t => VietnamTimeHelper.Format(t, "HH:mm:ss")).ToList()
        };

        if (recentTimes.Count == 0)
        {
            return chart;
        }

        var minTime = recentTimes[0];
        var records = await _db.MetricRecords
            .AsNoTracking()
            .Where(m => m.CheckedAt >= minTime)
            .Select(m => new { m.NodeId, m.CheckedAt, m.IsReachable, m.LatencyMs })
            .ToListAsync(ct);

        foreach (var node in nodes)
        {
            var nodeRecords = records
                .Where(r => r.NodeId == node.Id)
                .ToDictionary(r => r.CheckedAt, r => r);

            if (!nodeRecords.Values.Any(r => r.IsReachable))
            {
                continue;
            }

            var values = recentTimes
                .Select(t => nodeRecords.TryGetValue(t, out var rec) && rec.IsReachable
                    ? (double?)rec.LatencyMs
                    : null)
                .ToList();

            chart.Series.Add(new ChartSeriesDto
            {
                NodeName = node.Name,
                Values = values
            });
        }

        return chart;
    }
}
