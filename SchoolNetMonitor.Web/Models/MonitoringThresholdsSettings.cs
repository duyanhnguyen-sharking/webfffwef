namespace SchoolNetMonitor.Web.Models;

public class MonitoringThresholdsSettings
{
    public double WarningLatencyMs { get; set; } = 150;
    public int ProbeTimeoutMs { get; set; } = 2000;
    public int ScanIntervalSeconds { get; set; } = 10;

    public bool EnableMlAnomalyDetection { get; set; } = true;
    public double MlMinDeltaMs { get; set; } = 25;
    public double MlMinTriggerLatencyMs { get; set; } = 55;

    public int SuspiciousTcpConnectionsPerIp { get; set; } = 35;
    public int SuspiciousSynSentThreshold { get; set; } = 25;
    public double BandwidthWarningKBps { get; set; } = 10240;
}

public class SettingsPageViewModel
{
    public MonitoringThresholdsSettings Thresholds { get; set; } = new();
    public TelegramSettings Telegram { get; set; } = new();
    public TelegramBotRuntimeStatus BotStatus { get; set; } = new();
}
