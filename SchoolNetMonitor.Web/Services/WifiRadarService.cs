using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using SchoolNetMonitor.Web.Data;
using SchoolNetMonitor.Web.Models;

namespace SchoolNetMonitor.Web.Services;

/// <summary>
/// Phương án B — Radar Sóng Wi-Fi Giả mạo (Evil Twin) & Bắt Điểm phát 4G Hotspot trong Phòng thi:
/// - 100% Chế độ CHỈ ĐỌC (Read-Only): chỉ gọi lệnh chuẩn `netsh wlan` và API `WlanScan` thụ động của Windows.
/// - Không ngắt Wi-Fi đang dùng, không cần quyền Admin, an toàn tuyệt đối cho máy tính.
/// </summary>
public class WifiRadarService
{
    private const int MaxStoredEvents = 120;
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    private static readonly Regex MobileHotspotNameRegex = new(
        @"(?i)(\b(iPhone|iPad|Galaxy|Samsung|Pixel|Redmi|POCO|Xiaomi|OPPO|Vivo|Realme|OnePlus|Huawei|Honor|AndroidAP|AndroidShare|Hotspot|MobileAP|Tethering|Mi\s?\d+|Note\s?\d+|S2\d(\s?Ultra|\s?Plus|\s?FE)?)\b|iPhone\s+của|Galaxy\s+của|Điện\s+thoại)",
        RegexOptions.Compiled);

    private static readonly Regex SsidHeaderRegex = new(@"^SSID\s+\d+\s*:\s*(.*)$", RegexOptions.Compiled | RegexOptions.IgnoreCase);
    private static readonly Regex BssidHeaderRegex = new(@"^BSSID\s+\d+\s*:\s*(.+)$", RegexOptions.Compiled | RegexOptions.IgnoreCase);
    private static readonly Regex IntExtractRegex = new(@"-?\d+", RegexOptions.Compiled);

    private readonly string _settingsPath;
    private readonly string _statePath;
    private readonly SchoolNetProxyService _proxyService;
    private readonly TelegramAlertService _telegramService;
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly ILogger<WifiRadarService> _logger;

    private readonly object _fileLock = new();
    private readonly SemaphoreSlim _scanLock = new(1, 1);
    private readonly ConcurrentDictionary<string, (string Signature, DateTime SentUtc)> _alertCooldown = new(StringComparer.OrdinalIgnoreCase);

    private WifiRadarSettings? _cachedSettings;
    private WifiRadarState? _cachedState;
    private string _lastSavedStateSignature = string.Empty;

    public event Action? OnStateChanged;

    public WifiRadarService(
        IWebHostEnvironment env,
        SchoolNetProxyService proxyService,
        TelegramAlertService telegramService,
        IServiceScopeFactory scopeFactory,
        ILogger<WifiRadarService> logger)
    {
        var dataDir = Path.Combine(env.ContentRootPath, "App_Data");
        Directory.CreateDirectory(dataDir);

        _settingsPath = Path.Combine(dataDir, "wifi-radar-settings.json");
        _statePath = Path.Combine(dataDir, "wifi-radar-state.json");
        _proxyService = proxyService;
        _telegramService = telegramService;
        _scopeFactory = scopeFactory;
        _logger = logger;
    }

    public WifiRadarSettings GetSettings()
    {
        lock (_fileLock)
        {
            if (_cachedSettings != null)
            {
                return CloneSettings(_cachedSettings);
            }

            if (!File.Exists(_settingsPath))
            {
                var defaults = new WifiRadarSettings();
                SaveSettingsInternal(defaults);
                _cachedSettings = defaults;
                return CloneSettings(defaults);
            }

            try
            {
                var json = File.ReadAllText(_settingsPath);
                _cachedSettings = NormalizeSettings(JsonSerializer.Deserialize<WifiRadarSettings>(json) ?? new WifiRadarSettings());
                return CloneSettings(_cachedSettings);
            }
            catch
            {
                _cachedSettings = new WifiRadarSettings();
                return CloneSettings(_cachedSettings);
            }
        }
    }

    public WifiRadarState GetState()
    {
        lock (_fileLock)
        {
            if (_cachedState != null)
            {
                return _cachedState;
            }

            if (!File.Exists(_statePath))
            {
                _cachedState = new WifiRadarState();
                return _cachedState;
            }

            try
            {
                var json = File.ReadAllText(_statePath);
                _cachedState = JsonSerializer.Deserialize<WifiRadarState>(json) ?? new WifiRadarState();
                return _cachedState;
            }
            catch
            {
                _cachedState = new WifiRadarState();
                return _cachedState;
            }
        }
    }

    public bool IsExamStrictActive(WifiRadarSettings? settings = null)
    {
        var cfg = settings ?? GetSettings();
        if (cfg.StrictExamHotspotMode) return true;
        if (cfg.LinkWithProxyExamMode && _proxyService.GetSettings().ExamModeEnabled) return true;
        return false;
    }

    public bool IsDueForBackgroundScan()
    {
        var cfg = GetSettings();
        if (!cfg.Enabled) return false;
        var state = GetState();
        if (!state.LastCheckedAtUtc.HasValue) return true;
        return (DateTime.UtcNow - state.LastCheckedAtUtc.Value).TotalSeconds >= cfg.PollIntervalSeconds;
    }

    public void UpdateGeneralSettings(
        bool enabled,
        int pollIntervalSeconds,
        int hotspotSignalThresholdPercent,
        bool strictExamHotspotMode,
        bool linkWithProxyExamMode,
        bool alertOpenWifi,
        bool notifyTelegram,
        bool syncAlertsToIncidents,
        int alertCooldownMinutes)
    {
        var cfg = GetSettings();
        cfg.Enabled = enabled;
        cfg.PollIntervalSeconds = Math.Clamp(pollIntervalSeconds, 20, 600);
        cfg.HotspotSignalThresholdPercent = Math.Clamp(hotspotSignalThresholdPercent, 40, 95);
        cfg.StrictExamHotspotMode = strictExamHotspotMode;
        cfg.LinkWithProxyExamMode = linkWithProxyExamMode;
        cfg.AlertOpenWifi = alertOpenWifi;
        cfg.NotifyTelegram = notifyTelegram;
        cfg.SyncAlertsToIncidents = syncAlertsToIncidents;
        cfg.AlertCooldownMinutes = Math.Clamp(alertCooldownMinutes, 1, 1440);
        SaveSettings(cfg);
        _alertCooldown.Clear();
        ReevaluateCachedState(cfg);
    }

    public void SetStrictExamHotspotMode(bool enabled)
    {
        var cfg = GetSettings();
        cfg.StrictExamHotspotMode = enabled;
        SaveSettings(cfg);
        _alertCooldown.Clear();
        ReevaluateCachedState(cfg);
    }

    public (bool Success, string Message) AddProtectedSsid(string ssid)
    {
        var clean = (ssid ?? string.Empty).Trim();
        if (string.IsNullOrWhiteSpace(clean))
        {
            return (false, "Vui lòng nhập tên Wi-Fi (SSID) cần bảo vệ chống giả mạo Evil Twin.");
        }

        var cfg = GetSettings();
        if (cfg.ProtectedSsids.Any(s => string.Equals(s, clean, StringComparison.OrdinalIgnoreCase)))
        {
            return (false, $"Tên Wi-Fi '{clean}' đã nằm trong danh sách bảo vệ.");
        }

        cfg.ProtectedSsids.Add(clean);
        // Auto-trust currently visible encrypted APs of this SSID so admin doesn't get immediate self-alert
        var state = GetState();
        var nowVn = VietnamTimeHelper.Format(DateTime.UtcNow);
        var matchingAps = (state.LastResult?.AccessPoints ?? new List<WifiAccessPointItem>())
            .Where(a => !a.IsHiddenSsid && !a.IsOpenOrWeakSecurity && string.Equals(a.Ssid, clean, StringComparison.OrdinalIgnoreCase))
            .ToList();
        foreach (var ap in matchingAps)
        {
            UpsertTrustedAp(cfg, ap, nowVn);
        }

        SaveSettings(cfg);
        _alertCooldown.Clear();
        ReevaluateCachedState(cfg);
        return (true, $"Đã bảo vệ SSID '{clean}' chống giả mạo Evil Twin (kèm {matchingAps.Count} trạm BSSID hợp lệ hiện có).");
    }

    public void RemoveProtectedSsid(string ssid)
    {
        var cfg = GetSettings();
        cfg.ProtectedSsids.RemoveAll(s => string.Equals(s, ssid, StringComparison.OrdinalIgnoreCase));
        SaveSettings(cfg);
        _alertCooldown.Clear();
        ReevaluateCachedState(cfg);
    }

    public (bool Success, string Message) ApproveAccessPoint(WifiAccessPointItem ap)
    {
        var normBssid = SecurityWatchdogService.NormalizeMac(ap.Bssid);
        if (normBssid == "-")
        {
            return (false, "BSSID trạm phát không hợp lệ.");
        }

        var cfg = GetSettings();
        UpsertTrustedAp(cfg, ap, VietnamTimeHelper.Format(DateTime.UtcNow));
        SaveSettings(cfg);
        _alertCooldown.Clear();
        ReevaluateCachedState(cfg);
        return (true, $"Đã thêm trạm '{ap.DisplaySsid}' ({normBssid}) vào Kho Trạm Wi-Fi Chuẩn.");
    }

    public void RemoveTrustedAp(string bssid)
    {
        var norm = SecurityWatchdogService.NormalizeMac(bssid);
        var cfg = GetSettings();
        cfg.TrustedAps.RemoveAll(t => string.Equals(SecurityWatchdogService.NormalizeMac(t.Bssid), norm, StringComparison.OrdinalIgnoreCase));
        SaveSettings(cfg);
        _alertCooldown.Clear();
        ReevaluateCachedState(cfg);
    }

    public void ClearEvents()
    {
        var state = GetState();
        state.Events.Clear();
        SaveState(state);
        OnStateChanged?.Invoke();
    }

    public async Task<(bool Success, string Message)> CaptureCurrentWifiBaselineAsync(CancellationToken ct = default)
    {
        var result = await RunScanAsync("Chốt chuẩn Wi-Fi", refreshRadio: true, ct);
        if (!result.WlanAvailable || result.AccessPoints.Count == 0)
        {
            return (false, "Không đọc được danh sách trạm Wi-Fi xung quanh trong lượt quét này.");
        }

        var cfg = GetSettings();
        var nowVn = VietnamTimeHelper.Format(DateTime.UtcNow);
        var addedTrusted = 0;

        // Protect currently connected Wi-Fi SSID automatically!
        if (result.ActiveInterface.IsConnected && !string.IsNullOrWhiteSpace(result.ActiveInterface.Ssid) && result.ActiveInterface.Ssid != "-")
        {
            if (!cfg.ProtectedSsids.Any(s => string.Equals(s, result.ActiveInterface.Ssid, StringComparison.OrdinalIgnoreCase)))
            {
                cfg.ProtectedSsids.Add(result.ActiveInterface.Ssid);
            }
        }

        // Save all non-open, non-suspected-hotspot APs currently present as known ambient baseline
        foreach (var ap in result.AccessPoints.Where(a => !a.IsOpenOrWeakSecurity && !a.IsSuspectedHotspot))
        {
            UpsertTrustedAp(cfg, ap, nowVn);
            addedTrusted++;
        }

        SaveSettings(cfg);
        _alertCooldown.Clear();

        var state = GetState();
        state.LastResult = AnalyzeWifiEnvironment(
            result.ActiveInterface,
            result.AccessPoints,
            cfg,
            IsExamStrictActive(cfg),
            nowVn,
            result.ScanDurationMs);
        PrependEvent(state, new WifiRadarEventItem
        {
            TimestampVn = nowVn,
            Category = "Chốt Baseline Wi-Fi",
            Severity = "Info",
            Ssid = result.ActiveInterface.Ssid,
            Bssid = result.ActiveInterface.Bssid,
            Title = "Đã chốt Kho Trạm Wi-Fi Chuẩn & Bảo vệ Evil Twin",
            Details = $"Ghi nhận {addedTrusted} trạm phát hợp lệ xung quanh và bảo vệ SSID '{result.ActiveInterface.Ssid}'."
        });
        SaveState(state);
        OnStateChanged?.Invoke();

        return (true, $"Đã chốt {addedTrusted} trạm phát hợp lệ và bật bảo vệ chống Evil Twin cho '{result.ActiveInterface.Ssid}'.");
    }

    public async Task<WifiRadarCheckResult> RunScanAsync(string triggerSource = "Tự động", bool refreshRadio = false, CancellationToken ct = default)
    {
        await _scanLock.WaitAsync(ct);
        try
        {
            var sw = Stopwatch.StartNew();
            var cfg = GetSettings();
            var state = GetState();
            var nowUtc = DateTime.UtcNow;
            var nowVn = VietnamTimeHelper.Format(nowUtc);

            if (refreshRadio)
            {
                if (TryTriggerWindowsWlanScan())
                {
                    // Allow Windows Wi-Fi card ~1.1s to finish passive beacon harvest cleanly
                    await Task.Delay(1100, ct);
                }
            }

            // Single cmd/netsh invocation (halves OS process spawn overhead compared to 2 separate calls)
            var combined = await RunNetshUtf8Async("netsh wlan show interfaces & echo ===WIFI_RADAR_SPLIT=== & netsh wlan show networks mode=bssid", ct);
            var splitIdx = combined.IndexOf("===WIFI_RADAR_SPLIT===", StringComparison.Ordinal);
            var ifaceOutput = splitIdx >= 0 ? combined[..splitIdx] : string.Empty;
            var netOutput = splitIdx >= 0 ? combined[(splitIdx + "===WIFI_RADAR_SPLIT===".Length)..] : combined;
            var wlanOk = !string.IsNullOrWhiteSpace(netOutput)
                         && !netOutput.Contains("The following command was not found", StringComparison.OrdinalIgnoreCase)
                         && !netOutput.Contains("Wireless AutoConfig Service (wlansvc) is not running", StringComparison.OrdinalIgnoreCase);

            var activeIface = ParseNetshInterfaces(ifaceOutput);
            var aps = wlanOk ? ParseNetshNetworks(netOutput, activeIface.Bssid) : new List<WifiAccessPointItem>();
            var examStrict = IsExamStrictActive(cfg);

            sw.Stop();
            WifiRadarCheckResult result;
            if (!wlanOk)
            {
                result = new WifiRadarCheckResult
                {
                    CheckedAtVn = nowVn,
                    ScanDurationMs = sw.ElapsedMilliseconds,
                    Status = "Warning",
                    ExamStrictActive = examStrict,
                    WlanAvailable = false,
                    ActiveInterface = activeIface,
                    Summary = "Không đọc được dịch vụ Wi-Fi Windows (WLAN AutoConfig chưa bật hoặc đang chạy trong môi trường không có card Wi-Fi)."
                };
            }
            else
            {
                result = AnalyzeWifiEnvironment(activeIface, aps, cfg, examStrict, nowVn, sw.ElapsedMilliseconds);
                await NotifyAndSyncFindingsAsync(result, state.LastResult, cfg, state, ct);
            }

            state.LastCheckedAtUtc = nowUtc;
            state.LastCheckedAtVn = nowVn;
            state.TotalScansCount++;
            state.LastResult = result;

            var stateSig = $"{result.Status}|{result.ActiveInterface.Ssid}|{result.ActiveInterface.Bssid}|{result.TotalVisibleAps}|{result.Findings.Count}|{state.Events.Count}";
            var isManual = triggerSource.Contains("Thủ công", StringComparison.OrdinalIgnoreCase)
                           || triggerSource.Contains("Chốt", StringComparison.OrdinalIgnoreCase)
                           || triggerSource.Contains("Khởi động", StringComparison.OrdinalIgnoreCase);
            if (isManual || !string.Equals(stateSig, _lastSavedStateSignature, StringComparison.Ordinal))
            {
                _lastSavedStateSignature = stateSig;
                SaveState(state);
                OnStateChanged?.Invoke();
            }
            return result;
        }
        finally
        {
            _scanLock.Release();
        }
    }

    public static WifiActiveInterfaceInfo ParseNetshInterfaces(string? output)
    {
        var info = new WifiActiveInterfaceInfo();
        if (string.IsNullOrWhiteSpace(output)) return info;

        foreach (var rawLine in output.Split('\n'))
        {
            var line = rawLine.Trim();
            var colonIdx = line.IndexOf(':');
            if (colonIdx <= 0) continue;

            var key = line[..colonIdx].Trim();
            var val = line[(colonIdx + 1)..].Trim();

            if (key.Equals("Name", StringComparison.OrdinalIgnoreCase)) info.InterfaceName = val;
            else if (key.Equals("Description", StringComparison.OrdinalIgnoreCase)) info.AdapterDescription = val;
            else if (key.Equals("State", StringComparison.OrdinalIgnoreCase))
            {
                info.State = val;
                info.IsConnected = val.Equals("connected", StringComparison.OrdinalIgnoreCase);
            }
            else if (key.Equals("SSID", StringComparison.OrdinalIgnoreCase)) info.Ssid = val;
            else if (key.Equals("AP BSSID", StringComparison.OrdinalIgnoreCase) || key.Equals("BSSID", StringComparison.OrdinalIgnoreCase))
            {
                info.Bssid = SecurityWatchdogService.NormalizeMac(val);
            }
            else if (key.Equals("Band", StringComparison.OrdinalIgnoreCase)) info.Band = val;
            else if (key.Equals("Channel", StringComparison.OrdinalIgnoreCase)) info.Channel = ParseFirstInt(val);
            else if (key.Equals("Radio type", StringComparison.OrdinalIgnoreCase)) info.RadioType = val;
            else if (key.Equals("Authentication", StringComparison.OrdinalIgnoreCase)) info.Authentication = val;
            else if (key.Equals("Cipher", StringComparison.OrdinalIgnoreCase)) info.Cipher = val;
            else if (key.Equals("Signal", StringComparison.OrdinalIgnoreCase)) info.SignalPercent = Math.Clamp(ParseFirstInt(val), 0, 100);
            else if (key.Equals("Rssi", StringComparison.OrdinalIgnoreCase)) info.RssiDbm = ParseFirstInt(val);
            else if (key.StartsWith("Receive rate", StringComparison.OrdinalIgnoreCase)
                     && double.TryParse(val, System.Globalization.NumberStyles.Any, System.Globalization.CultureInfo.InvariantCulture, out var rxVal))
            {
                info.ReceiveRateMbps = rxVal;
            }
            else if (key.StartsWith("Transmit rate", StringComparison.OrdinalIgnoreCase)
                     && double.TryParse(val, System.Globalization.NumberStyles.Any, System.Globalization.CultureInfo.InvariantCulture, out var txVal))
            {
                info.TransmitRateMbps = txVal;
            }
        }

        if (string.IsNullOrWhiteSpace(info.Band) || info.Band == "-")
        {
            info.Band = InferBandFromChannel(info.Channel);
        }

        return info;
    }

    public static List<WifiAccessPointItem> ParseNetshNetworks(string? output, string? connectedBssid = null)
    {
        var list = new List<WifiAccessPointItem>();
        if (string.IsNullOrWhiteSpace(output)) return list;

        var normConnected = SecurityWatchdogService.NormalizeMac(connectedBssid);
        string currentSsid = string.Empty;
        bool currentHidden = false;
        string currentAuth = "-";
        string currentEnc = "-";
        WifiAccessPointItem? currentAp = null;

        void FinalizeCurrentAp()
        {
            if (currentAp == null) return;
            if (string.IsNullOrWhiteSpace(currentAp.Band) || currentAp.Band == "-")
            {
                currentAp.Band = InferBandFromChannel(currentAp.Channel);
            }
            currentAp.ProximityLabel = EstimateProximity(currentAp.SignalPercent);
            currentAp.IsOpenOrWeakSecurity = IsOpenOrWeakAuth(currentAp.Authentication, currentAp.Encryption);
            currentAp.IsCurrentConnected = normConnected != "-"
                                           && string.Equals(currentAp.Bssid, normConnected, StringComparison.OrdinalIgnoreCase);

            var (isHotspot, reason) = DetectNameBasedHotspot(currentAp);
            currentAp.IsSuspectedHotspot = isHotspot;
            currentAp.HotspotReason = reason;
            list.Add(currentAp);
            currentAp = null;
        }

        foreach (var rawLine in output.Split('\n'))
        {
            var line = rawLine.Trim();
            if (string.IsNullOrWhiteSpace(line)) continue;

            var ssidMatch = SsidHeaderRegex.Match(line);
            if (ssidMatch.Success)
            {
                FinalizeCurrentAp();
                currentSsid = ssidMatch.Groups[1].Value.Trim();
                currentHidden = string.IsNullOrWhiteSpace(currentSsid);
                currentAuth = "-";
                currentEnc = "-";
                continue;
            }

            var bssidMatch = BssidHeaderRegex.Match(line);
            if (bssidMatch.Success)
            {
                FinalizeCurrentAp();
                var mac = SecurityWatchdogService.NormalizeMac(bssidMatch.Groups[1].Value);
                currentAp = new WifiAccessPointItem
                {
                    Ssid = currentSsid,
                    IsHiddenSsid = currentHidden,
                    Bssid = mac,
                    IsRandomizedBssid = SecurityWatchdogService.IsLocallyAdministeredMac(mac),
                    Vendor = SecurityWatchdogService.ResolveMacVendor(mac),
                    Authentication = currentAuth,
                    Encryption = currentEnc
                };
                continue;
            }

            var colonIdx = line.IndexOf(':');
            if (colonIdx <= 0) continue;

            var key = line[..colonIdx].Trim();
            var val = line[(colonIdx + 1)..].Trim();

            if (currentAp == null)
            {
                if (key.Equals("Authentication", StringComparison.OrdinalIgnoreCase)) currentAuth = val;
                else if (key.Equals("Encryption", StringComparison.OrdinalIgnoreCase)) currentEnc = val;
            }
            else
            {
                if (key.Equals("Signal", StringComparison.OrdinalIgnoreCase)) currentAp.SignalPercent = Math.Clamp(ParseFirstInt(val), 0, 100);
                else if (key.Equals("Radio type", StringComparison.OrdinalIgnoreCase)) currentAp.RadioType = val;
                else if (key.Equals("Band", StringComparison.OrdinalIgnoreCase)) currentAp.Band = val;
                else if (key.Equals("Channel", StringComparison.OrdinalIgnoreCase)) currentAp.Channel = ParseFirstInt(val);
            }
        }

        FinalizeCurrentAp();

        return list
            .OrderByDescending(a => a.IsCurrentConnected)
            .ThenByDescending(a => a.SignalPercent)
            .ThenBy(a => a.DisplaySsid)
            .ToList();
    }

    /// <summary>
    /// Bộ phân tích thuần (pure static) cho Phương án B:
    /// 1) Bắt Wi-Fi Giả mạo Evil Twin (trùng tên SSID được bảo vệ nhưng tụt xuống Open/WEP hoặc phát từ BSSID/MAC lạ).
    /// 2) Bắt Điểm phát 4G Hotspot di động (theo tên máy điện thoại iPhone/Galaxy/AndroidAP... HOẶC trong Chế độ Thi: bắt cả Hotspot đổi tên có MAC ngẫu nhiên + sóng gần).
    /// 3) Cảnh báo mạng Open không mật khẩu & tính toán mức nghẽn kênh sóng (2.4 GHz / 5 GHz).
    /// </summary>
    public static WifiRadarCheckResult AnalyzeWifiEnvironment(
        WifiActiveInterfaceInfo activeInterface,
        List<WifiAccessPointItem> accessPoints,
        WifiRadarSettings settings,
        bool examStrictActive,
        string nowVn,
        long scanDurationMs = 0)
    {
        var findings = new List<WifiFindingItem>();
        var trustedAps = settings.TrustedAps ?? new List<WifiTrustedApItem>();
        var trustedBssids = trustedAps
            .Select(t => SecurityWatchdogService.NormalizeMac(t.Bssid))
            .Where(m => m != "-")
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        var trustedBssidsBySsid = trustedAps
            .Where(t => !string.IsNullOrWhiteSpace(t.Ssid))
            .GroupBy(t => t.Ssid.Trim(), StringComparer.OrdinalIgnoreCase)
            .ToDictionary(
                g => g.Key,
                g => g.Select(x => SecurityWatchdogService.NormalizeMac(x.Bssid)).ToHashSet(StringComparer.OrdinalIgnoreCase),
                StringComparer.OrdinalIgnoreCase);

        // Protected SSIDs = explicit list + SSIDs present in TrustedAps + currently connected SSID (automatic out-of-the-box Evil Twin shield!)
        var protectedSsids = new HashSet<string>(
            (settings.ProtectedSsids ?? new List<string>()).Where(s => !string.IsNullOrWhiteSpace(s)).Select(s => s.Trim()),
            StringComparer.OrdinalIgnoreCase);
        foreach (var k in trustedBssidsBySsid.Keys) protectedSsids.Add(k);
        if (activeInterface.IsConnected && !string.IsNullOrWhiteSpace(activeInterface.Ssid) && activeInterface.Ssid != "-")
        {
            protectedSsids.Add(activeInterface.Ssid.Trim());
        }

        // Check whether a protected SSID is known to be encrypted
        var encryptedProtectedSsids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var t in trustedAps.Where(t => !IsOpenOrWeakAuth(t.Authentication, "CCMP") && !string.IsNullOrWhiteSpace(t.Ssid)))
        {
            encryptedProtectedSsids.Add(t.Ssid.Trim());
        }
        if (activeInterface.IsConnected && !IsOpenOrWeakAuth(activeInterface.Authentication, activeInterface.Cipher) && !string.IsNullOrWhiteSpace(activeInterface.Ssid))
        {
            encryptedProtectedSsids.Add(activeInterface.Ssid.Trim());
        }

        var hasTrustedBaseline = trustedBssids.Count > 0;
        var normConnectedBssid = SecurityWatchdogService.NormalizeMac(activeInterface.Bssid);

        foreach (var ap in accessPoints)
        {
            var apBssid = SecurityWatchdogService.NormalizeMac(ap.Bssid);
            var bandCh = $"{ap.Band} • Ch {ap.Channel}";
            var isTrusted = trustedBssids.Contains(apBssid) || ap.IsCurrentConnected;

            // 1) EVIL TWIN DETECTION (same SSID as protected/school/current Wi-Fi!)
            if (!ap.IsHiddenSsid && protectedSsids.Contains(ap.Ssid.Trim()))
            {
                // 1A: Encryption downgrade clone (e.g., School Wi-Fi is WPA2/WPA3, attacker broadcasts same SSID as OPEN!)
                if (ap.IsOpenOrWeakSecurity && encryptedProtectedSsids.Contains(ap.Ssid.Trim()) && !ap.IsCurrentConnected)
                {
                    findings.Add(new WifiFindingItem
                    {
                        CategoryCode = "EVIL_TWIN_DOWNGRADE",
                        Severity = "Critical",
                        Ssid = ap.DisplaySsid,
                        Bssid = apBssid,
                        SignalPercent = ap.SignalPercent,
                        BandChannel = bandCh,
                        Authentication = ap.Authentication,
                        Vendor = ap.Vendor,
                        Title = $"[EVIL TWIN KHẨN CẤP] Wi-Fi giả mạo '{ap.Ssid}' KHÔNG MẬT KHẨU ({ap.Authentication})!",
                        Details = $"Trạm lạ {apBssid} ({ap.Vendor}, sóng {ap.SignalPercent}% — {ap.ProximityLabel}) phát trùng tên Wi-Fi được bảo vệ '{ap.Ssid}' nhưng hạ chuẩn bảo mật xuống {ap.Authentication} để lừa đánh cắp mật khẩu!"
                    });
                    continue;
                }

                // 1B: Rogue BSSID clone of a protected SSID whose legitimate BSSIDs were locked
                if (trustedBssidsBySsid.TryGetValue(ap.Ssid.Trim(), out var allowedBssids)
                    && allowedBssids.Count > 0
                    && !allowedBssids.Contains(apBssid)
                    && !ap.IsCurrentConnected)
                {
                    findings.Add(new WifiFindingItem
                    {
                        CategoryCode = "EVIL_TWIN_ROGUE_BSSID",
                        Severity = "Critical",
                        Ssid = ap.DisplaySsid,
                        Bssid = apBssid,
                        SignalPercent = ap.SignalPercent,
                        BandChannel = bandCh,
                        Authentication = ap.Authentication,
                        Vendor = ap.Vendor,
                        Title = $"[NGHI EVIL TWIN] Trùng tên Wi-Fi '{ap.Ssid}' từ cục phát MAC lạ!",
                        Details = $"Phát hiện BSSID lạ {apBssid} ({ap.Vendor}, {bandCh}, sóng {ap.SignalPercent}%) mạo danh SSID '{ap.Ssid}' (không khớp {allowedBssids.Count} trạm chuẩn đã chốt)."
                    });
                    continue;
                }
            }

            // 2) MOBILE 4G HOTSPOT DETECTION (Name-based OR Exam-mode close randomized rogue AP!)
            var isCloseSignal = ap.SignalPercent >= settings.HotspotSignalThresholdPercent;
            if (!isTrusted && ap.IsSuspectedHotspot && (examStrictActive || isCloseSignal))
            {
                findings.Add(new WifiFindingItem
                {
                    CategoryCode = examStrictActive ? "EXAM_HOTSPOT_4G" : "HOTSPOT_4G",
                    Severity = examStrictActive ? "Critical" : "Warning",
                    Ssid = ap.DisplaySsid,
                    Bssid = apBssid,
                    SignalPercent = ap.SignalPercent,
                    BandChannel = bandCh,
                    Authentication = ap.Authentication,
                    Vendor = ap.Vendor,
                    Title = examStrictActive
                        ? $"[VI PHẠM PHÒNG THI] Phát hiện điểm phát 4G Hotspot '{ap.DisplaySsid}' ({ap.SignalPercent}%)!"
                        : $"Phát hiện điểm phát 4G Hotspot gần đây: '{ap.DisplaySsid}' ({ap.SignalPercent}%)",
                    Details = $"{ap.HotspotReason}. Sóng {ap.SignalPercent}% ({ap.ProximityLabel}), {bandCh}, MAC {apBssid} ({ap.Vendor})."
                });
                continue;
            }

            // 2B: In Strict Exam Mode, catch RENAMED hidden-name Phone Hotspots (not in locked baseline + Randomized MAC + Close signal!)
            if (examStrictActive && hasTrustedBaseline && !isTrusted && isCloseSignal && ap.IsRandomizedBssid && !ap.IsHiddenSsid)
            {
                ap.IsSuspectedHotspot = true;
                ap.HotspotReason = "Nghi Hotspot 4G đổi tên trong phòng thi (MAC ngẫu nhiên mới xuất hiện + sóng gần)";
                findings.Add(new WifiFindingItem
                {
                    CategoryCode = "EXAM_HOTSPOT_4G",
                    Severity = "Critical",
                    Ssid = ap.DisplaySsid,
                    Bssid = apBssid,
                    SignalPercent = ap.SignalPercent,
                    BandChannel = bandCh,
                    Authentication = ap.Authentication,
                    Vendor = ap.Vendor,
                    Title = $"[PHÒNG THI] Nghi Hotspot 4G đổi tên mới bật: '{ap.DisplaySsid}' ({ap.SignalPercent}%)!",
                    Details = $"Trạm phát mới chưa có trong Baseline, dùng MAC ngẫu nhiên ({apBssid}) với cường độ sóng rất gần ({ap.SignalPercent}% — {ap.ProximityLabel}, {bandCh})."
                });
                continue;
            }

            // 3) STRONG HIDDEN SSID IN EXAM MODE
            if (examStrictActive && !isTrusted && ap.IsHiddenSsid && isCloseSignal)
            {
                findings.Add(new WifiFindingItem
                {
                    CategoryCode = "HIDDEN_STRONG_AP",
                    Severity = "Warning",
                    Ssid = ap.DisplaySsid,
                    Bssid = apBssid,
                    SignalPercent = ap.SignalPercent,
                    BandChannel = bandCh,
                    Authentication = ap.Authentication,
                    Vendor = ap.Vendor,
                    Title = $"[PHÒNG THI] Phát hiện mạng Wi-Fi Ẩn tên (Hidden SSID) sóng mạnh ({ap.SignalPercent}%)!",
                    Details = $"Trạm ẩn tên phát sóng gần ({ap.ProximityLabel}, {bandCh}, BSSID {apBssid}) — có thể dùng để lén chia sẻ mạng trong phòng thi."
                });
                continue;
            }

            // 4) OPEN / UNENCRYPTED WI-FI NEARBY
            if (settings.AlertOpenWifi && !isTrusted && ap.IsOpenOrWeakSecurity && ap.SignalPercent >= 50)
            {
                findings.Add(new WifiFindingItem
                {
                    CategoryCode = "OPEN_WIFI",
                    Severity = "Warning",
                    Ssid = ap.DisplaySsid,
                    Bssid = apBssid,
                    SignalPercent = ap.SignalPercent,
                    BandChannel = bandCh,
                    Authentication = ap.Authentication,
                    Vendor = ap.Vendor,
                    Title = $"Cảnh báo Wi-Fi không mật khẩu / bảo mật yếu: '{ap.DisplaySsid}' ({ap.Authentication})",
                    Details = $"Mạng mở {apBssid} ({bandCh}, sóng {ap.SignalPercent}%) không mã hóa lưu lượng — dễ bị nghe lén nếu thiết bị tự kết nối."
                });
            }
        }

        var (channelStats, channelAdvice) = BuildChannelStats(accessPoints, activeInterface);
        var evilCount = findings.Count(f => f.CategoryCode is "EVIL_TWIN_DOWNGRADE" or "EVIL_TWIN_ROGUE_BSSID");
        var hotspotCount = findings.Count(f => f.CategoryCode is "EXAM_HOTSPOT_4G" or "HOTSPOT_4G");
        var openCount = accessPoints.Count(a => a.IsOpenOrWeakSecurity);

        var hasCrit = findings.Any(f => f.Severity == "Critical");
        var hasWarn = findings.Any(f => f.Severity == "Warning");
        var status = hasCrit ? "Critical" : (hasWarn ? "Warning" : "OK");

        string summary;
        if (findings.Count == 0)
        {
            summary = $"An toàn: Đã quét {accessPoints.Count} trạm Wi-Fi quanh máy — 0 Evil Twin, 0 Hotspot 4G vi phạm.";
        }
        else
        {
            var parts = new List<string>();
            if (evilCount > 0) parts.Add($"{evilCount} nghi Wi-Fi giả mạo Evil Twin");
            if (hotspotCount > 0) parts.Add($"{hotspotCount} điểm phát 4G Hotspot");
            var others = findings.Count - evilCount - hotspotCount;
            if (others > 0) parts.Add($"{others} cảnh báo sóng mở/ẩn");
            summary = (examStrictActive ? "BÁO ĐỘNG PHÒNG THI (Wi-Fi): " : "Radar Wi-Fi phát hiện: ") + string.Join(", ", parts) + "!";
        }

        return new WifiRadarCheckResult
        {
            CheckedAtVn = nowVn,
            ScanDurationMs = scanDurationMs,
            Status = status,
            ExamStrictActive = examStrictActive,
            WlanAvailable = true,
            TotalVisibleAps = accessPoints.Count,
            EvilTwinCount = evilCount,
            HotspotCount = hotspotCount,
            OpenWeakApCount = openCount,
            ChannelAdvice = channelAdvice,
            Summary = summary,
            ActiveInterface = activeInterface,
            AccessPoints = accessPoints,
            Findings = findings
                .OrderByDescending(f => f.Severity == "Critical")
                .ThenByDescending(f => f.SignalPercent)
                .ToList(),
            ChannelStats = channelStats
        };
    }

    private static (bool IsHotspot, string Reason) DetectNameBasedHotspot(WifiAccessPointItem ap)
    {
        if (ap.IsHiddenSsid) return (false, string.Empty);

        if (MobileHotspotNameRegex.IsMatch(ap.Ssid))
        {
            return (true, $"Tên SSID mang dấu hiệu điện thoại / Hotspot di động ('{ap.Ssid}')");
        }

        if (ap.Vendor is "Apple" or "Samsung" or "Xiaomi" or "OPPO")
        {
            return (true, $"Mã phần cứng BSSID thuộc hãng điện thoại ({ap.Vendor})");
        }

        return (false, string.Empty);
    }

    private static (List<WifiChannelStatItem> Stats, string Advice) BuildChannelStats(
        List<WifiAccessPointItem> aps,
        WifiActiveInterfaceInfo active)
    {
        var stats = aps
            .Where(a => a.Channel > 0)
            .GroupBy(a => (Band: a.Band, Channel: a.Channel))
            .Select(g =>
            {
                var count = g.Count();
                var strong = g.Count(x => x.SignalPercent >= 70);
                var maxSig = g.Max(x => x.SignalPercent);
                var isCur = active.IsConnected
                            && active.Channel == g.Key.Channel
                            && string.Equals(active.Band, g.Key.Band, StringComparison.OrdinalIgnoreCase);
                var cong = count >= 6 || strong >= 4
                    ? "Nghẽn nặng"
                    : count >= 3
                        ? "Trung bình"
                        : "Thông thoáng";
                var samples = string.Join(", ", g.OrderByDescending(x => x.SignalPercent).Take(3).Select(x => x.DisplaySsid));

                return new WifiChannelStatItem
                {
                    Band = g.Key.Band,
                    Channel = g.Key.Channel,
                    ApCount = count,
                    StrongApCount = strong,
                    MaxSignalPercent = maxSig,
                    IsCurrentChannel = isCur,
                    CongestionLevel = cong,
                    SampleSsids = samples
                };
            })
            .OrderByDescending(s => s.IsCurrentChannel)
            .ThenByDescending(s => s.ApCount)
            .ThenBy(s => s.Band)
            .ThenBy(s => s.Channel)
            .ToList();

        if (!active.IsConnected || active.Channel <= 0)
        {
            return (stats, stats.Count > 0 ? $"Ghi nhận {stats.Count} kênh sóng hoạt động xung quanh." : "Chưa có dữ liệu kênh sóng.");
        }

        var currentStat = stats.FirstOrDefault(s => s.IsCurrentChannel);
        var curCount = currentStat?.ApCount ?? 1;

        var preferredChannels = active.Band.Contains("5", StringComparison.Ordinal)
            ? new[] { 36, 40, 44, 48, 149, 153, 157, 161 }
            : new[] { 1, 6, 11 };

        var bestChannel = preferredChannels
            .Select(ch => (Channel: ch, Count: stats.FirstOrDefault(s => s.Band == active.Band && s.Channel == ch)?.ApCount ?? 0))
            .OrderBy(x => x.Count)
            .First();

        var advice = curCount >= 4 && bestChannel.Channel != active.Channel
            ? $"Kênh đang dùng ({active.Band} Ch {active.Channel}) có {curCount} trạm đè sóng ({currentStat?.CongestionLevel}) — gợi ý chuyển Router sang Ch {bestChannel.Channel} ({bestChannel.Count} trạm)."
            : $"Kênh đang dùng ({active.Band} Ch {active.Channel}) đang ổn định ({curCount} trạm cùng kênh).";

        return (stats, advice);
    }

    private async Task NotifyAndSyncFindingsAsync(
        WifiRadarCheckResult result,
        WifiRadarCheckResult? previous,
        WifiRadarSettings cfg,
        WifiRadarState state,
        CancellationToken ct)
    {
        var importantFindings = result.Findings
            .Where(f => f.Severity == "Critical" || f.CategoryCode is "HOTSPOT_4G" or "EXAM_HOTSPOT_4G")
            .ToList();

        if (importantFindings.Count > 0)
        {
            var sig = string.Join("|", importantFindings
                .OrderBy(f => f.CategoryCode)
                .ThenBy(f => f.Bssid)
                .Select(f => $"{f.CategoryCode}:{f.Ssid}:{f.Bssid}:{f.Severity}"));

            var now = DateTime.UtcNow;
            var shouldSendTelegram = cfg.NotifyTelegram;
            var shouldRecordEvent = true;

            if (_alertCooldown.TryGetValue("wifi:radar", out var last)
                && string.Equals(last.Signature, sig, StringComparison.Ordinal))
            {
                shouldRecordEvent = false;
                shouldSendTelegram = shouldSendTelegram && (now - last.SentUtc).TotalMinutes >= cfg.AlertCooldownMinutes;
            }

            var top = importantFindings[0];
            var details = string.Join("; ", importantFindings.Take(3).Select(f => $"{f.Ssid} [{f.Bssid}, {f.SignalPercent}%] — {f.Title}"));
            var telegramSent = false;

            if (shouldSendTelegram)
            {
                var (ok, _) = await _telegramService.NotifySecurityWatchdogAlertAsync(
                    result.Status,
                    $"Radar Wi-Fi ({Environment.MachineName})",
                    top.Title,
                    details,
                    isRecovery: false,
                    ct);
                telegramSent = ok;
                _alertCooldown["wifi:radar"] = (sig, now);
                if (ok) shouldRecordEvent = true;
            }
            else if (!_alertCooldown.ContainsKey("wifi:radar"))
            {
                _alertCooldown["wifi:radar"] = (sig, now);
            }

            if (shouldRecordEvent)
            {
                PrependEvent(state, new WifiRadarEventItem
                {
                    TimestampVn = result.CheckedAtVn,
                    Category = result.EvilTwinCount > 0 ? "Evil Twin Wi-Fi" : "4G Hotspot Radar",
                    Severity = result.Status,
                    Ssid = top.Ssid,
                    Bssid = top.Bssid,
                    Title = top.Title,
                    Details = details,
                    TelegramSent = telegramSent
                });
            }

            if (cfg.SyncAlertsToIncidents)
            {
                await SyncWifiFindingToIncidentsAsync(result, top.Title, details, ct);
            }
        }
        else if (previous != null && (previous.EvilTwinCount > 0 || previous.HotspotCount > 0))
        {
            _alertCooldown.TryRemove("wifi:radar", out _);
            if (cfg.SyncAlertsToIncidents)
            {
                await ResolveOpenWifiIncidentsAsync(ct);
            }
            PrependEvent(state, new WifiRadarEventItem
            {
                TimestampVn = result.CheckedAtVn,
                Category = "Radar Wi-Fi",
                Severity = "Info",
                Ssid = result.ActiveInterface.Ssid,
                Bssid = result.ActiveInterface.Bssid,
                Title = "Sóng Wi-Fi xung quanh đã trở về trạng thái an toàn",
                Details = result.Summary
            });
        }
    }

    private async Task SyncWifiFindingToIncidentsAsync(
        WifiRadarCheckResult result,
        string title,
        string details,
        CancellationToken ct)
    {
        try
        {
            using var scope = _scopeFactory.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();

            var targetNode = await db.NetworkNodes.FirstOrDefaultAsync(n => n.Type == NodeType.Gateway, ct)
                             ?? await db.NetworkNodes.FirstOrDefaultAsync(ct);
            if (targetNode == null) return;

            var alertTitle = $"[Wi-Fi Radar] {title}";
            var now = DateTime.UtcNow;
            var sev = result.Status == "Critical" ? AlertSeverity.Critical : AlertSeverity.Warning;
            var existingOpen = await db.IncidentAlerts
                .FirstOrDefaultAsync(a => !a.IsResolved && a.Title.StartsWith("[Wi-Fi Radar]"), ct);
            if (existingOpen != null)
            {
                existingOpen.Title = alertTitle;
                existingOpen.Severity = sev;
                existingOpen.RootCauseHint = details;
                existingOpen.OccurrenceCount++;
                existingOpen.LastSeenAt = now;
                await db.SaveChangesAsync(ct);
                return;
            }

            db.IncidentAlerts.Add(new IncidentAlert
            {
                NodeId = targetNode.Id,
                Title = alertTitle,
                Severity = sev,
                RootCauseHint = details,
                SuggestedAction = "Mở trang Radar Wi-Fi & Chống Hotspot (/WifiRadar) để kiểm tra vị trí nguồn phát gần phòng, xác minh trạm Evil Twin hoặc yêu cầu thí sinh tắt Hotspot 4G.",
                IsResolved = false,
                OccurrenceCount = 1,
                CreatedAt = now,
                LastSeenAt = now
            });

            await db.SaveChangesAsync(ct);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Không thể đồng bộ cảnh báo Radar Wi-Fi sang IncidentAlerts.");
        }
    }

    private async Task ResolveOpenWifiIncidentsAsync(CancellationToken ct)
    {
        try
        {
            using var scope = _scopeFactory.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
            var openList = await db.IncidentAlerts
                .Where(a => !a.IsResolved && a.Title.StartsWith("[Wi-Fi Radar]"))
                .ToListAsync(ct);
            if (openList.Count == 0) return;

            var now = DateTime.UtcNow;
            foreach (var item in openList)
            {
                item.IsResolved = true;
                item.ResolvedAt = now;
            }
            await db.SaveChangesAsync(ct);
        }
        catch { }
    }

    private void ReevaluateCachedState(WifiRadarSettings cfg)
    {
        var state = GetState();
        if (state.LastResult.AccessPoints.Count == 0)
        {
            OnStateChanged?.Invoke();
            return;
        }

        // Re-evaluate name-based hotspot markers fresh before applying updated settings/baseline
        foreach (var ap in state.LastResult.AccessPoints)
        {
            var (isHotspot, reason) = DetectNameBasedHotspot(ap);
            ap.IsSuspectedHotspot = isHotspot;
            ap.HotspotReason = reason;
        }

        var nowVn = VietnamTimeHelper.Format(DateTime.UtcNow);
        state.LastResult = AnalyzeWifiEnvironment(
            state.LastResult.ActiveInterface,
            state.LastResult.AccessPoints,
            cfg,
            IsExamStrictActive(cfg),
            nowVn,
            state.LastResult.ScanDurationMs);
        SaveState(state);
        OnStateChanged?.Invoke();
    }

    private static void UpsertTrustedAp(WifiRadarSettings cfg, WifiAccessPointItem ap, string nowVn)
    {
        var normBssid = SecurityWatchdogService.NormalizeMac(ap.Bssid);
        if (normBssid == "-") return;

        cfg.TrustedAps.RemoveAll(t => string.Equals(SecurityWatchdogService.NormalizeMac(t.Bssid), normBssid, StringComparison.OrdinalIgnoreCase));
        cfg.TrustedAps.Add(new WifiTrustedApItem
        {
            Ssid = ap.DisplaySsid,
            Bssid = normBssid,
            Authentication = ap.Authentication,
            Band = ap.Band,
            Channel = ap.Channel,
            Vendor = ap.Vendor,
            ApprovedAtVn = nowVn
        });
    }

    private static bool IsOpenOrWeakAuth(string? auth, string? encryption)
    {
        var a = auth ?? string.Empty;
        var e = encryption ?? string.Empty;
        return a.Contains("Open", StringComparison.OrdinalIgnoreCase)
               || a.Contains("WEP", StringComparison.OrdinalIgnoreCase)
               || e.Equals("None", StringComparison.OrdinalIgnoreCase)
               || e.Contains("WEP", StringComparison.OrdinalIgnoreCase);
    }

    private static string InferBandFromChannel(int channel) => channel switch
    {
        >= 1 and <= 14 => "2.4 GHz",
        >= 32 => "5 GHz",
        _ => "-"
    };

    private static string EstimateProximity(int signalPercent) => signalPercent switch
    {
        >= 85 => "Rất gần (< 3m)",
        >= 70 => "Trong phòng (3–8m)",
        >= 50 => "Gần / Phòng bên",
        _ => "Xa"
    };

    private static int ParseFirstInt(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return 0;
        var m = IntExtractRegex.Match(raw);
        return m.Success && int.TryParse(m.Value, out var val) ? val : 0;
    }

    private static async Task<string> RunNetshUtf8Async(string netshCommand, CancellationToken ct)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "cmd.exe",
                Arguments = $"/c chcp 65001 >nul && {netshCommand}",
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
                StandardOutputEncoding = Encoding.UTF8
            };

            using var proc = Process.Start(psi);
            if (proc == null) return string.Empty;

            var output = await proc.StandardOutput.ReadToEndAsync(ct);
            await proc.WaitForExitAsync(ct);
            return output;
        }
        catch
        {
            return string.Empty;
        }
    }

    /// <summary>
    /// Kích hoạt lệnh làm mới danh sách sóng thụ động của Windows Native Wi-Fi API (giống bấm biểu tượng Wi-Fi góc màn hình).
    /// 100% chỉ đọc, không ngắt kết nối Wi-Fi và tự bỏ qua an toàn nếu card không hỗ trợ.
    /// </summary>
    private static bool TryTriggerWindowsWlanScan()
    {
        if (!OperatingSystem.IsWindows()) return false;

        IntPtr clientHandle = IntPtr.Zero;
        IntPtr listPtr = IntPtr.Zero;
        try
        {
            if (WlanOpenHandle(2, IntPtr.Zero, out _, out clientHandle) != 0)
            {
                return false;
            }

            if (WlanEnumInterfaces(clientHandle, IntPtr.Zero, out listPtr) != 0 || listPtr == IntPtr.Zero)
            {
                return false;
            }

            var count = Marshal.ReadInt32(listPtr);
            if (count <= 0) return false;

            // WLAN_INTERFACE_INFO_LIST: dwNumberOfItems (4 bytes), dwIndex (4 bytes), InterfaceInfo[0].InterfaceGuid (16 bytes)
            var guidBytes = new byte[16];
            Marshal.Copy(IntPtr.Add(listPtr, 8), guidBytes, 0, 16);
            var ifaceGuid = new Guid(guidBytes);
            return WlanScan(clientHandle, ref ifaceGuid, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero) == 0;
        }
        catch
        {
            return false;
        }
        finally
        {
            if (listPtr != IntPtr.Zero)
            {
                try { WlanFreeMemory(listPtr); } catch { }
            }
            if (clientHandle != IntPtr.Zero)
            {
                try { WlanCloseHandle(clientHandle, IntPtr.Zero); } catch { }
            }
        }
    }

    [DllImport("wlanapi.dll")]
    private static extern uint WlanOpenHandle(uint dwClientVersion, IntPtr pReserved, out uint pdwNegotiatedVersion, out IntPtr phClientHandle);

    [DllImport("wlanapi.dll")]
    private static extern uint WlanCloseHandle(IntPtr hClientHandle, IntPtr pReserved);

    [DllImport("wlanapi.dll")]
    private static extern uint WlanEnumInterfaces(IntPtr hClientHandle, IntPtr pReserved, out IntPtr ppInterfaceList);

    [DllImport("wlanapi.dll")]
    private static extern uint WlanScan(IntPtr hClientHandle, ref Guid pInterfaceGuid, IntPtr pDot11Ssid, IntPtr pIeData, IntPtr pReserved);

    [DllImport("wlanapi.dll")]
    private static extern void WlanFreeMemory(IntPtr pMemory);

    private static void PrependEvent(WifiRadarState state, WifiRadarEventItem item)
    {
        state.Events.Insert(0, item);
        if (state.Events.Count > MaxStoredEvents)
        {
            state.Events = state.Events.Take(MaxStoredEvents).ToList();
        }
    }

    private void SaveSettings(WifiRadarSettings settings)
    {
        lock (_fileLock)
        {
            var normalized = NormalizeSettings(settings);
            _cachedSettings = normalized;
            SaveSettingsInternal(normalized);
        }
    }

    private void SaveSettingsInternal(WifiRadarSettings settings)
    {
        File.WriteAllText(_settingsPath, JsonSerializer.Serialize(settings, JsonOptions));
    }

    private void SaveState(WifiRadarState state)
    {
        lock (_fileLock)
        {
            _cachedState = state;
            File.WriteAllText(_statePath, JsonSerializer.Serialize(state, JsonOptions));
        }
    }

    private static WifiRadarSettings CloneSettings(WifiRadarSettings s) => new()
    {
        Enabled = s.Enabled,
        PollIntervalSeconds = s.PollIntervalSeconds,
        HotspotSignalThresholdPercent = s.HotspotSignalThresholdPercent,
        StrictExamHotspotMode = s.StrictExamHotspotMode,
        LinkWithProxyExamMode = s.LinkWithProxyExamMode,
        AlertOpenWifi = s.AlertOpenWifi,
        NotifyTelegram = s.NotifyTelegram,
        SyncAlertsToIncidents = s.SyncAlertsToIncidents,
        AlertCooldownMinutes = s.AlertCooldownMinutes,
        ProtectedSsids = s.ProtectedSsids.ToList(),
        TrustedAps = s.TrustedAps.ToList()
    };

    private static WifiRadarSettings NormalizeSettings(WifiRadarSettings s) => new()
    {
        Enabled = s.Enabled,
        PollIntervalSeconds = Math.Clamp(s.PollIntervalSeconds, 20, 600),
        HotspotSignalThresholdPercent = Math.Clamp(s.HotspotSignalThresholdPercent, 40, 95),
        StrictExamHotspotMode = s.StrictExamHotspotMode,
        LinkWithProxyExamMode = s.LinkWithProxyExamMode,
        AlertOpenWifi = s.AlertOpenWifi,
        NotifyTelegram = s.NotifyTelegram,
        SyncAlertsToIncidents = s.SyncAlertsToIncidents,
        AlertCooldownMinutes = Math.Clamp(s.AlertCooldownMinutes, 1, 1440),
        ProtectedSsids = s.ProtectedSsids ?? new List<string>(),
        TrustedAps = s.TrustedAps ?? new List<WifiTrustedApItem>()
    };
}
