namespace SchoolNetMonitor.Web.Models;

public class TelegramSettings
{
    public bool Enabled { get; set; }
    public string BotToken { get; set; } = string.Empty;
    public string ChatId { get; set; } = string.Empty;
    public int CooldownSeconds { get; set; } = 60;
    public bool EnableTwoWayCommands { get; set; } = true;
}

public class TelegramBotRuntimeStatus
{
    public bool IsPollingActive { get; set; }
    public string StateText { get; set; } = "Đang khởi tạo...";
    public string LastPollAtVn { get; set; } = "-";
    public string LastCommandInfo { get; set; } = "Chưa nhận lệnh nào";
    public string LastError { get; set; } = string.Empty;
}
