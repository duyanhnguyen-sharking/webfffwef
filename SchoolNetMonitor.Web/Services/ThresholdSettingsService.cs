using System.Text.Json;
using SchoolNetMonitor.Web.Models;

namespace SchoolNetMonitor.Web.Services;

public class ThresholdSettingsService
{
    private readonly string _settingsFilePath;
    private readonly object _fileLock = new();

    public ThresholdSettingsService(IWebHostEnvironment env)
    {
        var appDataDir = Path.Combine(env.ContentRootPath, "App_Data");
        Directory.CreateDirectory(appDataDir);
        _settingsFilePath = Path.Combine(appDataDir, "threshold-settings.json");

        var legacyPath = Path.Combine(env.ContentRootPath, "threshold-settings.json");
        if (!File.Exists(_settingsFilePath) && File.Exists(legacyPath))
        {
            try { File.Move(legacyPath, _settingsFilePath); } catch { }
        }

        if (!File.Exists(_settingsFilePath))
        {
            SaveSettings(new MonitoringThresholdsSettings());
        }
    }

    public MonitoringThresholdsSettings GetSettings()
    {
        lock (_fileLock)
        {
            if (!File.Exists(_settingsFilePath))
            {
                return new MonitoringThresholdsSettings();
            }

            var json = File.ReadAllText(_settingsFilePath);
            var loaded = JsonSerializer.Deserialize<MonitoringThresholdsSettings>(json)
                ?? new MonitoringThresholdsSettings();
            return Clamp(loaded);
        }
    }

    public void SaveSettings(MonitoringThresholdsSettings settings)
    {
        var normalized = Clamp(settings);
        lock (_fileLock)
        {
            var json = JsonSerializer.Serialize(normalized, new JsonSerializerOptions { WriteIndented = true });
            File.WriteAllText(_settingsFilePath, json);
        }
    }

    public void ResetToDefaults()
    {
        SaveSettings(new MonitoringThresholdsSettings());
    }

    private static MonitoringThresholdsSettings Clamp(MonitoringThresholdsSettings s) => new()
    {
        WarningLatencyMs = Math.Clamp(s.WarningLatencyMs, 10, 5000),
        ProbeTimeoutMs = Math.Clamp(s.ProbeTimeoutMs, 500, 5000),
        ScanIntervalSeconds = Math.Clamp(s.ScanIntervalSeconds, 5, 300),
        EnableMlAnomalyDetection = s.EnableMlAnomalyDetection,
        MlMinDeltaMs = Math.Clamp(s.MlMinDeltaMs, 5, 1000),
        MlMinTriggerLatencyMs = Math.Clamp(s.MlMinTriggerLatencyMs, 10, 2000),
        SuspiciousTcpConnectionsPerIp = Math.Clamp(s.SuspiciousTcpConnectionsPerIp, 5, 1000),
        SuspiciousSynSentThreshold = Math.Clamp(s.SuspiciousSynSentThreshold, 5, 1000),
        BandwidthWarningKBps = s.BandwidthWarningKBps <= 0 ? 0 : Math.Clamp(s.BandwidthWarningKBps, 100, 1000000)
    };
}
