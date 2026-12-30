using System.Net;
using System.Text;
using Microsoft.AspNetCore.SignalR;
using Microsoft.EntityFrameworkCore;
using SchoolNetMonitor.Web.Data;
using SchoolNetMonitor.Web.Hubs;

namespace SchoolNetMonitor.Web.Services;

public class TelegramBotCommandService
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly MaintenanceWindowService _maintenanceService;
    private readonly SlaReportService _slaService;
    private readonly IHubContext<MonitoringHub> _hubContext;
    private readonly object _statusLock = new();
    private readonly Models.TelegramBotRuntimeStatus _runtimeStatus = new();

    public TelegramBotCommandService(
        IServiceScopeFactory scopeFactory,
        MaintenanceWindowService maintenanceService,
        SlaReportService slaService,
        IHubContext<MonitoringHub> hubContext)
    {
        _scopeFactory = scopeFactory;
        _maintenanceService = maintenanceService;
        _slaService = slaService;
        _hubContext = hubContext;
    }

    public Models.TelegramBotRuntimeStatus GetRuntimeStatus()
    {
        lock (_statusLock)
        {
            return new Models.TelegramBotRuntimeStatus
            {
                IsPollingActive = _runtimeStatus.IsPollingActive,
                StateText = _runtimeStatus.StateText,
                LastPollAtVn = _runtimeStatus.LastPollAtVn,
                LastCommandInfo = _runtimeStatus.LastCommandInfo,
                LastError = _runtimeStatus.LastError
            };
        }
    }

    public void UpdateRuntimeStatus(
        bool isPollingActive,
        string stateText,
        bool touchPollTime = false,
        string? lastCommand = null,
        string? lastError = null)
    {
        lock (_statusLock)
        {
            _runtimeStatus.IsPollingActive = isPollingActive;
            _runtimeStatus.StateText = stateText;
            if (touchPollTime)
            {
                _runtimeStatus.LastPollAtVn = VietnamTimeHelper.Format(DateTime.UtcNow);
            }
            if (lastCommand != null)
            {
                _runtimeStatus.LastCommandInfo = lastCommand;
            }
            if (lastError != null)
            {
                _runtimeStatus.LastError = lastError;
            }
        }
    }

    public async Task<string> HandleCommandTextAsync(string rawText, CancellationToken ct = default)
    {
        var trimmed = (rawText ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(trimmed))
        {
            return BuildHelpMessage();
        }

        var parts = trimmed.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        var cmd = parts[0].ToLowerInvariant();
        var atIdx = cmd.IndexOf('@');
        if (atIdx > 0)
        {
            cmd = cmd[..atIdx];
        }

        return cmd switch
        {
            "/start" or "/help" => BuildHelpMessage(),
            "/status" => await HandleStatusAsync(ct),
            "/scan" => await HandleScanAsync(ct),
            "/incidents" => await HandleIncidentsAsync(ct),
            "/resolve" => await HandleResolveAsync(parts.Length > 1 ? parts[1] : string.Empty, ct),
            "/sla" => await HandleSlaAsync(ct),
            "/maintenance" => HandleMaintenance(),
            _ => $"❓ Không hiểu lệnh <code>{WebUtility.HtmlEncode(cmd)}</code>.\n\n" + BuildHelpMessage()
        };
    }

    private async Task<string> HandleStatusAsync(CancellationToken ct)
    {
        using var scope = _scopeFactory.CreateScope();
        var cycle = scope.ServiceProvider.GetRequiredService<MonitoringCycleService>();
        var snap = await cycle.BuildSnapshotAsync(ct);

        var maintLine = snap.ActiveMaintenanceCount > 0
            ? $"\n• <b>Đang bảo trì:</b> {snap.ActiveMaintenanceCount} cửa sổ ({WebUtility.HtmlEncode(snap.ActiveMaintenanceSummary)})"
            : string.Empty;

        return
            $"📊 <b>TÌNH TRẠNG HẠ TẦNG MẠNG NHÀ TRƯỜNG</b>\n" +
            $"• <b>Thiết bị:</b> 🟢 Online: <b>{snap.OnlineNodes}/{snap.TotalNodes}</b> | 🟡 Warn: {snap.WarningNodes} | 🔴 Off: {snap.OfflineNodes}\n" +
            $"• <b>Điểm Nguy cơ AI:</b> <b>{snap.RiskScore}/100</b> ({WebUtility.HtmlEncode(snap.RiskLevel)})\n" +
            $"• <b>Sự cố đang mở:</b> <b>{snap.ActiveAlertsCount}</b>\n" +
            $"• <b>Độ trễ TB:</b> {snap.AverageLatencyMs} ms\n" +
            $"• <b>Lưu lượng thật:</b> ↓ {snap.DownloadKBps} KB/s | ↑ {snap.UploadKBps} KB/s ({snap.ActiveTcpConnections} TCP)" +
            maintLine +
            $"\n• <b>Cập nhật:</b> {WebUtility.HtmlEncode(snap.UpdatedAtVn)} (Giờ VN)";
    }

    private async Task<string> HandleScanAsync(CancellationToken ct)
    {
        using var scope = _scopeFactory.CreateScope();
        var cycle = scope.ServiceProvider.GetRequiredService<MonitoringCycleService>();
        var checkedCount = await cycle.ExecuteCycleAsync(ct);
        var snap = await cycle.BuildSnapshotAsync(ct);

        return
            $"🔄 <b>ĐÃ QUÉT TOÀN MẠNG THÀNH CÔNG ({checkedCount} thiết bị)</b>\n" +
            $"• <b>Online:</b> {snap.OnlineNodes}/{snap.TotalNodes} | <b>Offline:</b> {snap.OfflineNodes}\n" +
            $"• <b>Độ trễ TB:</b> {snap.AverageLatencyMs} ms | <b>Sự cố mở:</b> {snap.ActiveAlertsCount}\n" +
            $"• <b>Thời gian:</b> {WebUtility.HtmlEncode(snap.UpdatedAtVn)} (Giờ VN)";
    }

    private async Task<string> HandleIncidentsAsync(CancellationToken ct)
    {
        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var openAlerts = await db.IncidentAlerts
            .Include(a => a.Node)
            .Where(a => !a.IsResolved)
            .OrderByDescending(a => a.CreatedAt)
            .Take(10)
            .ToListAsync(ct);

        if (openAlerts.Count == 0)
        {
            return "✅ <b>Hiện không có sự cố nào đang mở!</b> Hệ thống hoạt động ổn định.";
        }

        var sb = new StringBuilder();
        sb.AppendLine($"🚨 <b>SỰ CỐ ĐANG MỞ ({openAlerts.Count})</b>");
        foreach (var a in openAlerts)
        {
            var icon = a.Severity == Models.AlertSeverity.Critical ? "🔴" : "🟡";
            sb.AppendLine($"{icon} <b>#{a.Id}</b> [{a.Severity}] {WebUtility.HtmlEncode(a.Title)} ({VietnamTimeHelper.Format(a.CreatedAt)})");
        }
        sb.AppendLine("\n💡 Nhắn <code>/resolve &lt;ID&gt;</code> (VD: <code>/resolve " + openAlerts[0].Id + "</code>) để đóng sự cố.");
        return sb.ToString();
    }

    private async Task<string> HandleResolveAsync(string idArg, CancellationToken ct)
    {
        if (!int.TryParse(idArg.TrimStart('#'), out var alertId))
        {
            return "⚠️ Cú pháp: <code>/resolve &lt;ID&gt;</code> (ví dụ: <code>/resolve 12</code>). Nhắn <code>/incidents</code> để xem mã ID.";
        }

        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var alert = await db.IncidentAlerts.FindAsync(new object[] { alertId }, ct);
        if (alert == null)
        {
            return $"❌ Không tìm thấy sự cố có mã <b>#{alertId}</b>.";
        }

        if (alert.IsResolved)
        {
            return $"ℹ️ Sự cố <b>#{alertId}</b> ({WebUtility.HtmlEncode(alert.Title)}) đã được xử lý từ trước.";
        }

        alert.IsResolved = true;
        alert.ResolvedAt = DateTime.UtcNow;
        await db.SaveChangesAsync(ct);

        var cycle = scope.ServiceProvider.GetRequiredService<MonitoringCycleService>();
        var snap = await cycle.BuildSnapshotAsync(ct);
        await _hubContext.Clients.All.SendAsync("ReceiveNetworkUpdate", snap, ct);

        return $"✅ <b>Đã đóng sự cố #{alertId}</b>: {WebUtility.HtmlEncode(alert.Title)}\nThời gian: {VietnamTimeHelper.Format(DateTime.UtcNow)} (Giờ VN)";
    }

    private async Task<string> HandleSlaAsync(CancellationToken ct)
    {
        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var sla = await _slaService.BuildReportAsync(db, 7, ct);

        return
            $"📈 <b>BÁO CÁO SLA 7 NGÀY GẦN NHẤT</b>\n" +
            $"• <b>Độ sẵn sàng (Uptime):</b> <b>{sla.OverallUptimePercent}%</b> ({sla.TotalSuccessfulChecks}/{sla.TotalChecks} lượt)\n" +
            $"• <b>MTTD (Phát hiện TB):</b> {WebUtility.HtmlEncode(sla.MttdFormatted)}\n" +
            $"• <b>MTTR (Khắc phục TB):</b> {WebUtility.HtmlEncode(sla.MttrFormatted)}\n" +
            $"• <b>Tổng sự cố:</b> {sla.TotalIncidents} (Mở: {sla.OpenIncidents}, Đóng: {sla.ResolvedIncidents})";
    }

    private string HandleMaintenance()
    {
        var active = _maintenanceService.GetActiveWindows();
        if (active.Count == 0)
        {
            return "🛠️ Hiện không có cửa sổ bảo trì nào đang hiệu lực. Mọi cảnh báo đang hoạt động bình thường.";
        }

        var sb = new StringBuilder();
        sb.AppendLine($"🛠️ <b>CỬA SỔ BẢO TRÌ ĐANG HIỆU LỰC ({active.Count})</b>");
        foreach (var w in active)
        {
            sb.AppendLine($"• <b>{WebUtility.HtmlEncode(w.Title)}</b> — {WebUtility.HtmlEncode(w.TargetDisplayName)} (đến {WebUtility.HtmlEncode(w.EndAtVn)})");
        }
        return sb.ToString();
    }

    private static string BuildHelpMessage() =>
        "🤖 <b>SchoolNetMonitor — Bot Điều khiển 2 Chiều</b>\n" +
        "Các lệnh hỗ trợ:\n" +
        "• <code>/status</code> — Xem nhanh tình trạng mạng & độ trễ\n" +
        "• <code>/scan</code> — Quét kiểm tra toàn mạng ngay\n" +
        "• <code>/incidents</code> — Liệt kê các sự cố đang mở\n" +
        "• <code>/resolve &lt;ID&gt;</code> — Đánh dấu xử lý xong sự cố\n" +
        "• <code>/sla</code> — Xem Uptime %, MTTD, MTTR 7 ngày\n" +
        "• <code>/maintenance</code> — Xem lịch bảo trì đang hiệu lực\n" +
        "• <code>/help</code> — Hiển thị hướng dẫn này";
}
