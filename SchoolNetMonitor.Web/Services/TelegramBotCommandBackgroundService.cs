using System.Net;
using System.Text.Json;

namespace SchoolNetMonitor.Web.Services;

public class TelegramBotCommandBackgroundService : BackgroundService
{
    private readonly TelegramAlertService _telegramService;
    private readonly TelegramBotCommandService _commandService;
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly ILogger<TelegramBotCommandBackgroundService> _logger;

    private long _nextUpdateOffset;
    private string _webhookClearedForToken = string.Empty;

    public TelegramBotCommandBackgroundService(
        TelegramAlertService telegramService,
        TelegramBotCommandService commandService,
        IHttpClientFactory httpClientFactory,
        ILogger<TelegramBotCommandBackgroundService> logger)
    {
        _telegramService = telegramService;
        _commandService = commandService;
        _httpClientFactory = httpClientFactory;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await Task.Delay(TimeSpan.FromSeconds(2), stoppingToken);

        while (!stoppingToken.IsCancellationRequested)
        {
            var settings = _telegramService.GetSettings();
            if (!settings.EnableTwoWayCommands)
            {
                _commandService.UpdateRuntimeStatus(false, "Đang tắt (chưa tích Bật Bot Telegram 2 chiều)", lastError: string.Empty);
                await Task.Delay(TimeSpan.FromSeconds(4), stoppingToken);
                continue;
            }

            if (string.IsNullOrWhiteSpace(settings.BotToken) || string.IsNullOrWhiteSpace(settings.ChatId))
            {
                _commandService.UpdateRuntimeStatus(false, "Thiếu Bot Token hoặc Chat ID", lastError: string.Empty);
                await Task.Delay(TimeSpan.FromSeconds(4), stoppingToken);
                continue;
            }

            try
            {
                if (!string.Equals(_webhookClearedForToken, settings.BotToken, StringComparison.Ordinal))
                {
                    await ClearWebhookIfAnyAsync(settings.BotToken, stoppingToken);
                    _webhookClearedForToken = settings.BotToken;
                }

                await PollOnceAsync(settings.BotToken, settings.ChatId, stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _commandService.UpdateRuntimeStatus(false, "Lỗi kết nối Telegram API (thử lại sau 8 giây)", lastError: ex.Message);
                _logger.LogWarning(ex, "Tạm hoãn Telegram Long Polling 8s do lỗi kết nối.");
                await Task.Delay(TimeSpan.FromSeconds(8), stoppingToken);
            }
        }
    }

    private async Task ClearWebhookIfAnyAsync(string botToken, CancellationToken ct)
    {
        try
        {
            var client = _httpClientFactory.CreateClient();
            client.Timeout = TimeSpan.FromSeconds(8);
            var url = $"https://api.telegram.org/bot{botToken}/deleteWebhook?drop_pending_updates=false";
            using var _ = await client.GetAsync(url, ct);
        }
        catch
        {
            // Bỏ qua nếu không gọi được deleteWebhook; PollOnceAsync sẽ ghi nhận lỗi thật nếu mạng không thông.
        }
    }

    private async Task PollOnceAsync(string botToken, string allowedChatId, CancellationToken ct)
    {
        var client = _httpClientFactory.CreateClient();
        client.Timeout = TimeSpan.FromSeconds(30);
        var url = $"https://api.telegram.org/bot{botToken}/getUpdates?offset={_nextUpdateOffset}&timeout=20&allowed_updates=%5B%22message%22%5D";

        _commandService.UpdateRuntimeStatus(true, "Đang lắng nghe lệnh từ Telegram (Long Polling)...", touchPollTime: true);
        using var resp = await client.GetAsync(url, ct);

        if (resp.StatusCode == HttpStatusCode.Conflict)
        {
            const string conflictMsg = "HTTP 409 Conflict: đang có phiên/ứng dụng khác dùng chung Bot Token này. Hãy tắt bản chạy thừa.";
            _commandService.UpdateRuntimeStatus(false, "Xung đột phiên Bot (409 Conflict)", touchPollTime: true, lastError: conflictMsg);
            _logger.LogWarning(conflictMsg);
            await Task.Delay(TimeSpan.FromSeconds(12), ct);
            return;
        }

        var json = await resp.Content.ReadAsStringAsync(ct);
        if (!resp.IsSuccessStatusCode)
        {
            _commandService.UpdateRuntimeStatus(
                false,
                $"Telegram API trả về lỗi {(int)resp.StatusCode}",
                touchPollTime: true,
                lastError: json.Length > 200 ? json[..200] : json);
            await Task.Delay(TimeSpan.FromSeconds(8), ct);
            return;
        }

        _commandService.UpdateRuntimeStatus(true, "Đang lắng nghe lệnh từ Telegram (sẵn sàng)", touchPollTime: true, lastError: string.Empty);

        using var doc = JsonDocument.Parse(json);
        if (!doc.RootElement.TryGetProperty("result", out var result) || result.ValueKind != JsonValueKind.Array)
        {
            return;
        }

        var minFreshUnixSec = DateTimeOffset.UtcNow.AddMinutes(-3).ToUnixTimeSeconds();

        foreach (var upd in result.EnumerateArray())
        {
            if (upd.TryGetProperty("update_id", out var idEl) && idEl.TryGetInt64(out var updId))
            {
                _nextUpdateOffset = Math.Max(_nextUpdateOffset, updId + 1);
            }

            if (!upd.TryGetProperty("message", out var msgEl) || msgEl.ValueKind != JsonValueKind.Object)
            {
                continue;
            }

            // Bỏ qua các tin nhắn quá cũ (> 3 phút trước), nhưng vẫn xử lý lệnh vừa nhắn trước khi mở web.
            if (msgEl.TryGetProperty("date", out var dateEl) && dateEl.TryGetInt64(out var msgUnixDate))
            {
                if (msgUnixDate < minFreshUnixSec)
                {
                    continue;
                }
            }

            if (!msgEl.TryGetProperty("chat", out var chatEl)
                || !chatEl.TryGetProperty("id", out var chatIdEl))
            {
                continue;
            }

            var incomingChatId = chatIdEl.ValueKind == JsonValueKind.Number
                ? chatIdEl.GetInt64().ToString()
                : chatIdEl.GetString() ?? string.Empty;

            if (!string.Equals(incomingChatId, allowedChatId.Trim(), StringComparison.Ordinal))
            {
                _commandService.UpdateRuntimeStatus(
                    true,
                    "Đang lắng nghe lệnh từ Telegram (sẵn sàng)",
                    touchPollTime: true,
                    lastError: $"Bỏ qua tin nhắn từ Chat ID lạ: {incomingChatId} (đang cấu hình: {allowedChatId.Trim()}).");
                continue;
            }

            if (!msgEl.TryGetProperty("text", out var textEl) || textEl.ValueKind != JsonValueKind.String)
            {
                continue;
            }

            var text = textEl.GetString() ?? string.Empty;
            if (!text.TrimStart().StartsWith('/'))
            {
                continue;
            }

            _logger.LogInformation("Nhận lệnh Telegram 2 chiều: {Cmd}", text);
            var replyHtml = await _commandService.HandleCommandTextAsync(text, ct);
            var (sentOk, sendMsg) = await _telegramService.SendCommandReplyAsync(replyHtml, ct);

            _commandService.UpdateRuntimeStatus(
                true,
                "Đang lắng nghe lệnh từ Telegram (sẵn sàng)",
                touchPollTime: true,
                lastCommand: $"{text.Trim()} ({VietnamTimeHelper.Format(DateTime.UtcNow)})",
                lastError: sentOk ? string.Empty : $"Không gửi được phản hồi: {sendMsg}");
        }
    }
}
