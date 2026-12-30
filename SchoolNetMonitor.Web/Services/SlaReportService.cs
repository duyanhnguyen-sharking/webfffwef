using System.Globalization;
using System.Text;
using Microsoft.EntityFrameworkCore;
using SchoolNetMonitor.Web.Data;
using SchoolNetMonitor.Web.Models;

namespace SchoolNetMonitor.Web.Services;

public class SlaReportService
{
    private readonly ThresholdSettingsService _thresholdService;

    public SlaReportService(ThresholdSettingsService thresholdService)
    {
        _thresholdService = thresholdService;
    }

    public async Task<SlaReportViewModel> BuildReportAsync(
        AppDbContext db,
        int days = 7,
        CancellationToken ct = default)
    {
        var selectedDays = days is 7 or 14 or 30 or 90 ? days : 7;
        var todayVn = VietnamTimeHelper.NowVietnam().Date;
        var startDateVn = todayVn.AddDays(-(selectedDays - 1));
        var startDateStr = startDateVn.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        var endDateStr = todayVn.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        var startUtc = DateTime.UtcNow.AddDays(-selectedDays);

        var dailyRows = await db.DailySlaSummaries
            .Where(s => string.Compare(s.DateVn, startDateStr) >= 0)
            .ToListAsync(ct);

        var alerts = await db.IncidentAlerts
            .Include(a => a.Node)
            .ThenInclude(n => n!.Zone)
            .Where(a => a.CreatedAt >= startUtc)
            .OrderByDescending(a => a.CreatedAt)
            .ToListAsync(ct);

        var recentOkMetrics = await db.MetricRecords
            .Where(m => m.IsReachable && m.CheckedAt >= startUtc)
            .Select(m => new { m.NodeId, m.CheckedAt })
            .ToListAsync(ct);

        var okTimesByNode = recentOkMetrics
            .GroupBy(m => m.NodeId)
            .ToDictionary(
                g => g.Key,
                g => g.Select(x => x.CheckedAt).OrderBy(t => t).ToList());

        var vm = new SlaReportViewModel
        {
            SelectedDays = selectedDays,
            PeriodLabel = $"{startDateVn:dd/MM/yyyy} → {todayVn:dd/MM/yyyy} ({selectedDays} ngày)",
            GeneratedAtVn = VietnamTimeHelper.Format(DateTime.UtcNow),
            ActiveDaysCount = dailyRows.Select(r => r.DateVn).Distinct().Count(),
            TotalChecks = dailyRows.Sum(r => r.TotalChecks),
            TotalSuccessfulChecks = dailyRows.Sum(r => r.SuccessfulChecks),
            TotalFailedChecks = dailyRows.Sum(r => r.FailedChecks),
            TotalIncidents = alerts.Count,
            ResolvedIncidents = alerts.Count(a => a.IsResolved),
            OpenIncidents = alerts.Count(a => !a.IsResolved)
        };

        vm.OverallUptimePercent = vm.TotalChecks > 0
            ? Math.Round(vm.TotalSuccessfulChecks * 100.0 / vm.TotalChecks, 3)
            : 0;

        var totalLatSamples = dailyRows.Sum(r => r.LatencySamples);
        vm.OverallAvgLatencyMs = totalLatSamples > 0
            ? Math.Round(dailyRows.Sum(r => r.LatencySumMs) / totalLatSamples, 2)
            : 0;

        // Calculate real MTTR from resolved IncidentAlerts
        var resolvedDurationsSec = alerts
            .Where(a => a.IsResolved && a.ResolvedAt.HasValue)
            .Select(a => Math.Max(0, (a.ResolvedAt!.Value - a.CreatedAt).TotalSeconds))
            .ToList();

        if (resolvedDurationsSec.Count > 0)
        {
            var avgSec = resolvedDurationsSec.Average();
            vm.MttrMinutes = Math.Round(avgSec / 60.0, 2);
            vm.MttrFormatted = FormatDurationSeconds(avgSec);
        }
        else
        {
            vm.MttrFormatted = vm.TotalIncidents > 0 ? "Chưa có sự cố đã đóng" : "Không có sự cố";
        }

        // Calculate empirical MTTD (gap from previous healthy probe to IncidentAlert.CreatedAt)
        var empiricalDetectSecs = new List<double>();
        foreach (var alert in alerts)
        {
            if (okTimesByNode.TryGetValue(alert.NodeId, out var okTimes))
            {
                var prevOk = okTimes.LastOrDefault(t => t < alert.CreatedAt && (alert.CreatedAt - t).TotalMinutes <= 10);
                if (prevOk != default)
                {
                    empiricalDetectSecs.Add(Math.Max(1, (alert.CreatedAt - prevOk).TotalSeconds));
                }
            }
        }

        var scanIntervalSec = _thresholdService.GetSettings().ScanIntervalSeconds;
        if (empiricalDetectSecs.Count > 0)
        {
            vm.MttdSeconds = Math.Round(empiricalDetectSecs.Average(), 1);
            vm.MttdFormatted = FormatDurationSeconds(vm.MttdSeconds.Value);
            vm.MttdBasisNote = $"Đo thực tế từ lịch sử quét ({empiricalDetectSecs.Count} sự cố)";
        }
        else if (alerts.Count > 0)
        {
            vm.MttdSeconds = Math.Round(scanIntervalSec / 2.0, 1);
            vm.MttdFormatted = FormatDurationSeconds(vm.MttdSeconds.Value);
            vm.MttdBasisNote = $"Ước lượng theo chu kỳ quét nền ({scanIntervalSec}s / 2)";
        }
        else
        {
            vm.MttdFormatted = $"≤ {scanIntervalSec} giây";
            vm.MttdBasisNote = $"Chưa phát sinh sự cố • Ngưỡng phát hiện tối đa = {scanIntervalSec}s";
        }

        // Build daily calendar trend across all days in range
        var alertsByDate = alerts
            .GroupBy(a => VietnamTimeHelper.Format(a.CreatedAt, "yyyy-MM-dd"))
            .ToDictionary(g => g.Key, g => g.Count());

        var rowsByDate = dailyRows
            .GroupBy(r => r.DateVn)
            .ToDictionary(g => g.Key, g => g.ToList());

        for (var d = startDateVn; d <= todayVn; d = d.AddDays(1))
        {
            var key = d.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
            var dayRows = rowsByDate.GetValueOrDefault(key) ?? new List<DailySlaSummary>();
            var checks = dayRows.Sum(x => x.TotalChecks);
            var ok = dayRows.Sum(x => x.SuccessfulChecks);
            var fail = dayRows.Sum(x => x.FailedChecks);
            var latCnt = dayRows.Sum(x => x.LatencySamples);
            var avgLat = latCnt > 0 ? Math.Round(dayRows.Sum(x => x.LatencySumMs) / latCnt, 2) : 0;
            var incFromTable = dayRows.Sum(x => x.NewIncidentsCount);
            var incCount = Math.Max(incFromTable, alertsByDate.GetValueOrDefault(key));

            vm.DailyTrend.Add(new DailyTrendPoint
            {
                DateVn = key,
                Label = d.ToString("dd/MM", CultureInfo.InvariantCulture),
                TotalChecks = checks,
                FailedChecks = fail,
                UptimePercent = checks > 0 ? Math.Round(ok * 100.0 / checks, 2) : 0,
                AvgLatencyMs = avgLat,
                IncidentsCount = incCount
            });
        }

        // Group alerts by Zone & Node for per-zone / per-node MTTR
        var alertsByNode = alerts
            .GroupBy(a => a.NodeId)
            .ToDictionary(g => g.Key, g => g.ToList());

        var alertsByZone = alerts
            .Where(a => a.Node?.Zone != null)
            .GroupBy(a => a.Node!.Zone!.Name)
            .ToDictionary(g => g.Key, g => g.ToList(), StringComparer.OrdinalIgnoreCase);

        vm.ZoneSummaries = dailyRows
            .GroupBy(r => string.IsNullOrWhiteSpace(r.ZoneName) ? "Chưa phân vùng" : r.ZoneName)
            .Select(g =>
            {
                var checks = g.Sum(x => x.TotalChecks);
                var ok = g.Sum(x => x.SuccessfulChecks);
                var latCnt = g.Sum(x => x.LatencySamples);
                var zAlerts = alertsByZone.GetValueOrDefault(g.Key) ?? new List<IncidentAlert>();
                var zResolved = zAlerts.Where(a => a.IsResolved && a.ResolvedAt.HasValue).ToList();
                double? zMttr = zResolved.Count > 0
                    ? Math.Round(zResolved.Average(a => Math.Max(0, (a.ResolvedAt!.Value - a.CreatedAt).TotalMinutes)), 2)
                    : null;

                return new ZoneSlaItem
                {
                    ZoneName = g.Key,
                    NodesCount = g.Select(x => x.NodeId).Distinct().Count(),
                    TotalChecks = checks,
                    SuccessfulChecks = ok,
                    UptimePercent = checks > 0 ? Math.Round(ok * 100.0 / checks, 3) : 0,
                    AvgLatencyMs = latCnt > 0 ? Math.Round(g.Sum(x => x.LatencySumMs) / latCnt, 2) : 0,
                    IncidentsCount = Math.Max(g.Sum(x => x.NewIncidentsCount), zAlerts.Count),
                    MttrMinutes = zMttr
                };
            })
            .OrderBy(z => z.UptimePercent)
            .ThenBy(z => z.ZoneName)
            .ToList();

        vm.NodeSummaries = dailyRows
            .GroupBy(r => r.NodeId)
            .Select(g =>
            {
                var latest = g.OrderByDescending(x => x.DateVn).First();
                var checks = g.Sum(x => x.TotalChecks);
                var ok = g.Sum(x => x.SuccessfulChecks);
                var fail = g.Sum(x => x.FailedChecks);
                var latCnt = g.Sum(x => x.LatencySamples);
                var uptime = checks > 0 ? Math.Round(ok * 100.0 / checks, 3) : 0;
                var nAlerts = alertsByNode.GetValueOrDefault(g.Key) ?? new List<IncidentAlert>();
                var nResolved = nAlerts.Where(a => a.IsResolved && a.ResolvedAt.HasValue).ToList();
                double? nMttr = nResolved.Count > 0
                    ? Math.Round(nResolved.Average(a => Math.Max(0, (a.ResolvedAt!.Value - a.CreatedAt).TotalMinutes)), 2)
                    : null;

                return new NodeSlaItem
                {
                    NodeId = g.Key,
                    NodeName = latest.NodeName,
                    ZoneName = latest.ZoneName,
                    TotalChecks = checks,
                    SuccessfulChecks = ok,
                    FailedChecks = fail,
                    UptimePercent = uptime,
                    AvgLatencyMs = latCnt > 0 ? Math.Round(g.Sum(x => x.LatencySumMs) / latCnt, 2) : 0,
                    MaxLatencyMs = g.Max(x => x.MaxLatencyMs),
                    IncidentsCount = Math.Max(g.Sum(x => x.NewIncidentsCount), nAlerts.Count),
                    ResolvedIncidentsCount = nResolved.Count,
                    MttrMinutes = nMttr,
                    SlaGrade = ClassifySlaGrade(uptime, checks)
                };
            })
            .OrderBy(n => n.UptimePercent)
            .ThenBy(n => n.NodeName)
            .ToList();

        return vm;
    }

    public byte[] BuildCsvBytes(SlaReportViewModel report)
    {
        var sb = new StringBuilder();
        sb.AppendLine("Section,DateOrNode,Zone,TotalChecks,FailedChecks,UptimePct,AvgLatencyMs,MaxLatencyMs,Incidents,MttrMinutes,SlaGrade");

        foreach (var d in report.DailyTrend.Where(x => x.TotalChecks > 0 || x.IncidentsCount > 0))
        {
            sb.AppendLine(string.Join(",",
                CsvCell("DAILY"),
                CsvCell(d.DateVn),
                CsvCell("Toàn mạng"),
                CsvCell(d.TotalChecks.ToString(CultureInfo.InvariantCulture)),
                CsvCell(d.FailedChecks.ToString(CultureInfo.InvariantCulture)),
                CsvCell(d.UptimePercent.ToString(CultureInfo.InvariantCulture)),
                CsvCell(d.AvgLatencyMs.ToString(CultureInfo.InvariantCulture)),
                CsvCell("-"),
                CsvCell(d.IncidentsCount.ToString(CultureInfo.InvariantCulture)),
                CsvCell("-"),
                CsvCell("-")));
        }

        foreach (var n in report.NodeSummaries)
        {
            sb.AppendLine(string.Join(",",
                CsvCell("NODE"),
                CsvCell(n.NodeName),
                CsvCell(n.ZoneName),
                CsvCell(n.TotalChecks.ToString(CultureInfo.InvariantCulture)),
                CsvCell(n.FailedChecks.ToString(CultureInfo.InvariantCulture)),
                CsvCell(n.UptimePercent.ToString(CultureInfo.InvariantCulture)),
                CsvCell(n.AvgLatencyMs.ToString(CultureInfo.InvariantCulture)),
                CsvCell(n.MaxLatencyMs.ToString(CultureInfo.InvariantCulture)),
                CsvCell(n.IncidentsCount.ToString(CultureInfo.InvariantCulture)),
                CsvCell(n.MttrMinutes.HasValue ? n.MttrMinutes.Value.ToString(CultureInfo.InvariantCulture) : "-"),
                CsvCell(n.SlaGrade)));
        }

        var preamble = Encoding.UTF8.GetPreamble();
        var body = Encoding.UTF8.GetBytes(sb.ToString());
        var result = new byte[preamble.Length + body.Length];
        Buffer.BlockCopy(preamble, 0, result, 0, preamble.Length);
        Buffer.BlockCopy(body, 0, result, preamble.Length, body.Length);
        return result;
    }

    private static string ClassifySlaGrade(double uptimePct, int checks)
    {
        if (checks == 0) return "Chưa có dữ liệu";
        if (uptimePct >= 99.9) return "Xuất sắc (≥ 99.9%)";
        if (uptimePct >= 99.0) return "Đạt chuẩn (≥ 99%)";
        if (uptimePct >= 95.0) return "Cần cải thiện";
        return "Dưới chuẩn SLA";
    }

    private static string FormatDurationSeconds(double seconds)
    {
        if (seconds < 60)
        {
            return $"{Math.Round(seconds, 1)} giây";
        }
        var ts = TimeSpan.FromSeconds(seconds);
        if (ts.TotalHours < 1)
        {
            return $"{(int)ts.TotalMinutes} phút {ts.Seconds} giây";
        }
        return $"{(int)ts.TotalHours} giờ {ts.Minutes} phút";
    }

    private static string CsvCell(string? value)
    {
        var safe = value ?? string.Empty;
        if (safe.Length > 1 && (safe[0] == '=' || safe[0] == '+' || safe[0] == '@' || safe[0] == '-'))
        {
            safe = "'" + safe;
        }
        return "\"" + safe.Replace("\"", "\"\"") + "\"";
    }
}
