using System.Collections.Concurrent;
using System.Net;
using System.Text;
using System.Text.Json;
using SchoolNetMonitor.Web.Models;

namespace SchoolNetMonitor.Web.Services;

public class TelegramAlertService
{
    private readonly string _settingsFilePath;
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly ILogger<TelegramAlertService> _logger;
    private readonly ConcurrentDictionary<int, DateTime> _lastSentByNode = new();
    private readonly object _fileLock = new();

    public TelegramAlertService(
        IWebHostEnvironment env,
        IConfiguration configuration,
        IHttpClientFactory httpClientFactory,
        ILogger<TelegramAlertService> logger)
    {
        var appDataDir = Path.Combine(env.ContentRootPath, "App_Data");
        Directory.CreateDirectory(appDataDir);
        _settingsFilePath = Path.Combine(appDataDir, "telegram-settings.json");
        _httpClientFactory = httpClientFactory;
        _logger = logger;

        var legacyPath = Path.Combine(env.ContentRootPath, "telegram-settings.json");
        if (!File.Exists(_settingsFilePath) && File.Exists(legacyPath))
        {
            try { File.Move(legacyPath, _settingsFilePath); } catch { }
        }

        if (!File.Exists(_settingsFilePath))
        {
            var initial = new TelegramSettings();
            configuration.GetSection("Telegram").Bind(initial);
            SaveSettings(initial);
        }
    }

    public TelegramSettings GetSettings()
    {
        lock (_fileLock)
        {
            if (!File.Exists(_settingsFilePath))
            {
                return new TelegramSettings();
            }

            var json = File.ReadAllText(_settingsFilePath);
            return JsonSerializer.Deserialize<TelegramSettings>(json) ?? new TelegramSettings();
        }
    }

    public void SaveSettings(TelegramSettings settings)
    {
        settings.BotToken = settings.BotToken.Trim();
        settings.ChatId = settings.ChatId.Trim();
        settings.CooldownSeconds = Math.Clamp(settings.CooldownSeconds, 10, 3600);

        lock (_fileLock)
        {
            var json = JsonSerializer.Serialize(settings, new JsonSerializerOptions { WriteIndented = true });
            File.WriteAllText(_settingsFilePath, json);
        }
    }

    public async Task NotifyNewAlertAsync(IncidentAlert alert, NetworkNode node, CancellationToken ct = default)
    {
        var settings = GetSettings();
        if (!IsReady(settings))
        {
            return;
        }

        var now = DateTime.UtcNow;
        if (_lastSentByNode.TryGetValue(node.Id, out var lastSent)
            && (now - lastSent).TotalSeconds < settings.CooldownSeconds)
        {
            return;
        }

        _lastSentByNode[node.Id] = now;

        var icon = alert.Severity == AlertSeverity.Critical ? "🚨" : "⚠️";
        var text =
            $"{icon} <b>CẢNH BÁO MẠNG NHÀ TRƯỜNG</b>\n" +
            $"• <b>Sự cố:</b> {WebUtility.HtmlEncode(alert.Title)}\n" +
            $"• <b>Mức độ:</b> {alert.Severity}\n" +
            $"• <b>Địa chỉ:</b> <code>{WebUtility.HtmlEncode(node.HostAddress)}{(node.Port.HasValue ? $":{node.Port}" : "")}</code>\n" +
            $"• <b>Phân tích:</b> {WebUtility.HtmlEncode(alert.RootCauseHint)}\n" +
            $"• <b>Gợi ý xử lý:</b> {WebUtility.HtmlEncode(alert.SuggestedAction)}\n" +
            $"• <b>Thời gian:</b> {VietnamTimeHelper.Format(alert.CreatedAt)} (Giờ VN)";

        await SendMessageAsync(settings, text, ct);
    }

    public async Task NotifyRecoveredAsync(NetworkNode node, CancellationToken ct = default)
    {
        var settings = GetSettings();
        if (!IsReady(settings))
        {
            return;
        }

        var text =
            $"✅ <b>KHÔI PHỤC KẾT NỐI</b>\n" +
            $"• <b>Thiết bị:</b> {WebUtility.HtmlEncode(node.Name)}\n" +
            $"• <b>Độ trễ hiện tại:</b> {node.LastLatencyMs ?? 0} ms\n" +
            $"• <b>Thời gian:</b> {VietnamTimeHelper.Format(DateTime.UtcNow)} (Giờ VN)";

        await SendMessageAsync(settings, text, ct);
    }

    public Task<(bool Success, string Message)> SendTestMessageAsync(CancellationToken ct = default)
    {
        var settings = GetSettings();
        if (string.IsNullOrWhiteSpace(settings.BotToken) || string.IsNullOrWhiteSpace(settings.ChatId))
        {
            return Task.FromResult((false, "Vui lòng nhập đầy đủ Bot Token và Chat ID trước khi gửi thử."));
        }

        var text =
            $"🔔 <b>SchoolNetMonitor — Kết nối Telegram thành công!</b>\n" +
            $"Hệ thống giám sát hạ tầng mạng nhà trường đã sẵn sàng gửi cảnh báo sự cố.\n" +
            $"Thời gian: {VietnamTimeHelper.Format(DateTime.UtcNow)} (Giờ VN)";

        return SendMessageAsync(settings, text, ct);
    }

    public Task<(bool Success, string Message)> NotifyLogIdsSummaryAsync(
        LogIdsAnalysisReport report,
        CancellationToken ct = default)
    {
        var settings = GetSettings();
        if (!IsReady(settings))
        {
            return Task.FromResult((false, "Telegram chưa được bật hoặc chưa có Bot Token / Chat ID. Hãy kiểm tra ở mục Cài đặt."));
        }

        var topRules = report.RuleBreakdown.Count > 0
            ? string.Join(", ", report.RuleBreakdown.Take(3).Select(r => $"{r.RuleId} ({r.Count})"))
            : "Không có chữ ký bất thường";

        var topIp = report.TopOffenders.FirstOrDefault(i => i.SuspiciousCount > 0);
        var topIpText = topIp != null
            ? $"{WebUtility.HtmlEncode(topIp.IpAddress)} ({topIp.SuspiciousCount} dòng nghi vấn)"
            : "Không có";

        var text =
            $"🛡️ <b>CẢNH BÁO IDS TỪ NHẬT KÝ MẠNG / PROXY</b>\n" +
            $"• <b>Nguồn log:</b> <code>{WebUtility.HtmlEncode(Path.GetFileName(report.SourceLabel))}</code>\n" +
            $"• <b>Tổng dòng phân tích:</b> {report.ParsedEntriesCount} dòng ({report.AnalysisDurationMs} ms)\n" +
            $"• <b>Phát hiện:</b> 🚨 Critical: <b>{report.CriticalFindingsCount}</b> | ⚠️ Warning: <b>{report.WarningFindingsCount}</b>\n" +
            $"• <b>Chữ ký nổi bật:</b> {WebUtility.HtmlEncode(topRules)}\n" +
            $"• <b>IP nghi vấn nhất:</b> <code>{topIpText}</code>\n" +
            $"• <b>Thời gian:</b> {WebUtility.HtmlEncode(report.AnalyzedAtVn)} (Giờ VN)";

        return SendMessageAsync(settings, text, ct);
    }

    public Task<(bool Success, string Message)> NotifyPacketFindingsAsync(
        PacketAnalysisReport report,
        CancellationToken ct = default)
    {
        var settings = GetSettings();
        if (!IsReady(settings))
        {
            return Task.FromResult((false, "Telegram chưa được bật hoặc chưa có Bot Token / Chat ID. Hãy kiểm tra ở mục Cài đặt."));
        }

        var topFindings = report.Findings.Count > 0
            ? string.Join(", ", report.Findings.Take(3).Select(f => $"{f.RuleId} ({f.SourceIp})"))
            : "Không phát hiện bất thường";

        var text =
            $"📦 <b>PHÂN TÍCH GÓI TIN SÂU (.PCAP / DPI)</b>\n" +
            $"• <b>Nguồn capture:</b> <code>{WebUtility.HtmlEncode(Path.GetFileName(report.SourceLabel))}</code>\n" +
            $"• <b>Quy mô:</b> {report.TotalPackets} gói | {report.UniqueFlowsCount} luồng ({report.AnalysisDurationMs} ms)\n" +
            $"• <b>Cảnh báo:</b> 🚨 Critical: <b>{report.CriticalAlertsCount}</b> | ⚠️ Warning: <b>{report.WarningAlertsCount}</b>\n" +
            $"• <b>Nổi bật:</b> {WebUtility.HtmlEncode(topFindings)}\n" +
            $"• <b>Thời gian:</b> {WebUtility.HtmlEncode(report.AnalyzedAtVn)} (Giờ VN)";

        return SendMessageAsync(settings, text, ct);
    }

    public Task<(bool Success, string Message)> NotifySecurityWatchdogAlertAsync(
        string severity,
        string targetName,
        string title,
        string details,
        bool isRecovery = false,
        CancellationToken ct = default)
    {
        var settings = GetSettings();
        if (!IsReady(settings))
        {
            return Task.FromResult((false, "Telegram chưa bật hoặc chưa cấu hình."));
        }

        var icon = isRecovery ? "✅" : (severity == "Critical" ? "🚨" : "⚠️");
        var header = isRecovery
            ? "KHÔI PHỤC AN NINH ĐỊNH KỲ (WATCHDOG)"
            : "CẢNH BÁO AN NINH ĐỊNH KỲ (WATCHDOG)";

        var text =
            $"{icon} <b>{header}</b>\n" +
            $"• <b>Mục tiêu:</b> {WebUtility.HtmlEncode(targetName)}\n" +
            $"• <b>Sự kiện:</b> {WebUtility.HtmlEncode(title)}\n" +
            $"• <b>Chi tiết:</b> {WebUtility.HtmlEncode(details)}\n" +
            $"• <b>Thời gian:</b> {VietnamTimeHelper.Format(DateTime.UtcNow)} (Giờ VN)";

        return SendMessageAsync(settings, text, ct);
    }

    public Task<(bool Success, string Message)> NotifySecurityModuleAlertAsync(
        string category,
        string severity,
        string targetName,
        string title,
        string details,
        CancellationToken ct = default)
    {
        var settings = GetSettings();
        if (!IsReady(settings))
        {
            return Task.FromResult((false, "Telegram chưa bật hoặc chưa cấu hình."));
        }

        var icon = severity == "Critical" ? "🚨" : "🛡️";
        var header = string.IsNullOrWhiteSpace(category)
            ? "CẢNH BÁO AN NINH MẠNG"
            : category.Trim().ToUpperInvariant();

        var text =
            $"{icon} <b>{WebUtility.HtmlEncode(header)}</b>\n" +
            $"• <b>Mục tiêu:</b> {WebUtility.HtmlEncode(targetName)}\n" +
            $"• <b>Sự kiện:</b> {WebUtility.HtmlEncode(title)}\n" +
            $"• <b>Chi tiết:</b> {WebUtility.HtmlEncode(details)}\n" +
            $"• <b>Thời gian:</b> {VietnamTimeHelper.Format(DateTime.UtcNow)} (Giờ VN)";

        return SendMessageAsync(settings, text, ct);
    }

    public Task<(bool Success, string Message)> SendCommandReplyAsync(string htmlText, CancellationToken ct = default)
    {
        var settings = GetSettings();
        if (string.IsNullOrWhiteSpace(settings.BotToken) || string.IsNullOrWhiteSpace(settings.ChatId))
        {
            return Task.FromResult((false, "Chưa cấu hình Bot Token hoặc Chat ID."));
        }

        return SendMessageAsync(settings, htmlText, ct);
    }

    private static bool IsReady(TelegramSettings settings)
        => settings.Enabled
           && !string.IsNullOrWhiteSpace(settings.BotToken)
           && !string.IsNullOrWhiteSpace(settings.ChatId);

    private async Task<(bool Success, string Message)> SendMessageAsync(
        TelegramSettings settings,
        string htmlText,
        CancellationToken ct)
    {
        try
        {
            var client = _httpClientFactory.CreateClient();
            var url = $"https://api.telegram.org/bot{settings.BotToken}/sendMessage";
            var payload = JsonSerializer.Serialize(new
            {
                chat_id = settings.ChatId,
                text = htmlText,
                parse_mode = "HTML"
            });

            using var content = new StringContent(payload, Encoding.UTF8, "application/json");
            using var response = await client.PostAsync(url, content, ct);

            if (response.IsSuccessStatusCode)
            {
                return (true, "Đã gửi tin nhắn Telegram thành công!");
            }

            var body = await response.Content.ReadAsStringAsync(ct);
            _logger.LogWarning("Telegram API trả về lỗi {StatusCode}: {Body}", response.StatusCode, body);
            return (false, $"Telegram API báo lỗi ({(int)response.StatusCode}): {body}");
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Không thể gửi tin nhắn Telegram.");
            return (false, $"Lỗi kết nối Telegram: {ex.Message}");
        }
    }
}
