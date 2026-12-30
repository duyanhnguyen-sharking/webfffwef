using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.Json;
using SchoolNetMonitor.Web.Models;

namespace SchoolNetMonitor.Web.Services;

public partial class SecurityWatchdogService
{
    private const int MaxStoredEvents = 200;
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    private readonly string _settingsFilePath;
    private readonly string _stateFilePath;
    private readonly SecurityAuditService _auditService;
    private readonly RealNetworkInspectorService _inspector;
    private readonly TelegramAlertService _telegramService;
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly ILogger<SecurityWatchdogService> _logger;
    private readonly object _fileLock = new();
    private readonly SemaphoreSlim _scanLock = new(1, 1);
    private readonly ConcurrentDictionary<string, (string Signature, DateTime SentUtc)> _alertCooldown = new();
    private SecurityWatchdogState? _cachedState;

    public SecurityWatchdogService(
        IWebHostEnvironment env,
        SecurityAuditService auditService,
        RealNetworkInspectorService inspector,
        TelegramAlertService telegramService,
        IServiceScopeFactory scopeFactory,
        ILogger<SecurityWatchdogService> logger)
    {
        var appDataDir = Path.Combine(env.ContentRootPath, "App_Data");
        Directory.CreateDirectory(appDataDir);
        _settingsFilePath = Path.Combine(appDataDir, "security-watchdog.json");
        _stateFilePath = Path.Combine(appDataDir, "security-watchdog-state.json");
        _auditService = auditService;
        _inspector = inspector;
        _telegramService = telegramService;
        _scopeFactory = scopeFactory;
        _logger = logger;

        var legacySettingsPath = Path.Combine(env.ContentRootPath, "security-watchdog.json");
        if (!File.Exists(_settingsFilePath) && File.Exists(legacySettingsPath))
        {
            try { File.Move(legacySettingsPath, _settingsFilePath); } catch { }
        }

        var legacyStatePath = Path.Combine(env.ContentRootPath, "security-watchdog-state.json");
        if (!File.Exists(_stateFilePath) && File.Exists(legacyStatePath))
        {
            try { File.Move(legacyStatePath, _stateFilePath); } catch { }
        }

        if (!File.Exists(_settingsFilePath))
        {
            SaveSettings(new SecurityWatchdogSettings());
        }
    }

    public SecurityWatchdogSettings GetSettings()
    {
        lock (_fileLock)
        {
            if (!File.Exists(_settingsFilePath))
            {
                return new SecurityWatchdogSettings();
            }

            try
            {
                var json = File.ReadAllText(_settingsFilePath);
                var loaded = JsonSerializer.Deserialize<SecurityWatchdogSettings>(json);
                return NormalizeSettings(loaded ?? new SecurityWatchdogSettings());
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Không đọc được security-watchdog.json, dùng cấu hình mặc định.");
                return new SecurityWatchdogSettings();
            }
        }
    }

    public void SaveSettings(SecurityWatchdogSettings settings)
    {
        var normalized = NormalizeSettings(settings);
        lock (_fileLock)
        {
            var json = JsonSerializer.Serialize(normalized, JsonOptions);
            File.WriteAllText(_settingsFilePath, json);
        }
    }

    public SecurityWatchdogState GetState()
    {
        lock (_fileLock)
        {
            if (_cachedState != null)
            {
                return _cachedState;
            }

            if (!File.Exists(_stateFilePath))
            {
                _cachedState = new SecurityWatchdogState();
                return _cachedState;
            }

            try
            {
                var json = File.ReadAllText(_stateFilePath);
                _cachedState = JsonSerializer.Deserialize<SecurityWatchdogState>(json) ?? new SecurityWatchdogState();
                return _cachedState;
            }
            catch
            {
                _cachedState = new SecurityWatchdogState();
                return _cachedState;
            }
        }
    }

    public void UpdateGeneralSettings(
        bool enabled,
        int checkIntervalMinutes,
        int sslExpiryWarningDays,
        int alertCooldownMinutes,
        bool notifyTelegram,
        bool monitorLanDevices,
        bool lanActivePingSweep,
        bool enableFastArpGuard = true,
        int fastArpIntervalSeconds = 30,
        bool ignoreRandomizedMacAlerts = false,
        bool syncAlertsToIncidents = true)
    {
        var settings = GetSettings();
        settings.Enabled = enabled;
        settings.CheckIntervalMinutes = checkIntervalMinutes;
        settings.SslExpiryWarningDays = sslExpiryWarningDays;
        settings.AlertCooldownMinutes = alertCooldownMinutes;
        settings.NotifyTelegram = notifyTelegram;
        settings.MonitorLanDevices = monitorLanDevices;
        settings.LanActivePingSweep = lanActivePingSweep;
        settings.EnableFastArpGuard = enableFastArpGuard;
        settings.FastArpIntervalSeconds = fastArpIntervalSeconds;
        settings.IgnoreRandomizedMacAlerts = ignoreRandomizedMacAlerts;
        settings.SyncAlertsToIncidents = syncAlertsToIncidents;
        SaveSettings(settings);
    }

    public (bool Success, string Message) AddPortTarget(string name, string hostAddress, out WatchdogPortTarget? added)
    {
        added = null;
        var cleanHost = (hostAddress ?? string.Empty).Trim();
        if (string.IsNullOrWhiteSpace(cleanHost))
        {
            return (false, "Vui lòng nhập địa chỉ IP hoặc Hostname cần giám sát cổng.");
        }

        var settings = GetSettings();
        if (settings.PortTargets.Any(t => string.Equals(t.HostAddress, cleanHost, StringComparison.OrdinalIgnoreCase)))
        {
            return (false, $"Thiết bị {cleanHost} đã có trong danh sách giám sát cổng.");
        }

        var cleanName = string.IsNullOrWhiteSpace(name) ? cleanHost : name.Trim();
        added = new WatchdogPortTarget
        {
            Name = cleanName,
            HostAddress = cleanHost,
            AddedAtVn = VietnamTimeHelper.Format(DateTime.UtcNow)
        };
        settings.PortTargets.Add(added);
        SaveSettings(settings);
        return (true, $"Đã thêm '{cleanName}' ({cleanHost}) vào danh sách giám sát cổng định kỳ.");
    }

    public void RemovePortTarget(string targetId)
    {
        var settings = GetSettings();
        settings.PortTargets.RemoveAll(t => t.Id == targetId);
        SaveSettings(settings);

        var state = GetState();
        state.PortResults.RemoveAll(r => r.TargetId == targetId);
        SaveState(state);
    }

    public async Task<(bool Success, string Message)> CapturePortBaselineAsync(string targetId, CancellationToken ct = default)
    {
        var settings = GetSettings();
        var target = settings.PortTargets.FirstOrDefault(t => t.Id == targetId);
        if (target == null)
        {
            return (false, "Không tìm thấy mục tiêu cổng LAN.");
        }

        var audit = await _auditService.RunPortAuditAsync(target.HostAddress, ct);
        if (!string.IsNullOrEmpty(audit.ErrorMessage))
        {
            return (false, audit.ErrorMessage);
        }

        var openPorts = audit.Items.Where(i => i.IsOpen).Select(i => i.Port).OrderBy(p => p).ToList();
        settings = GetSettings();
        var latestTarget = settings.PortTargets.FirstOrDefault(t => t.Id == targetId);
        if (latestTarget == null)
        {
            return (false, "Mục tiêu đã bị xóa.");
        }

        latestTarget.HasBaseline = true;
        latestTarget.BaselinePorts = openPorts;
        SaveSettings(settings);
        _alertCooldown.TryRemove($"port:{targetId}", out _);

        var state = GetState();
        var label = openPorts.Count > 0 ? string.Join(", ", openPorts) : "Không có cổng nào mở";
        var highRiskPorts = audit.Items.Where(i => i.IsOpen && i.RiskLevel == "Cao").Select(i => i.Port).OrderBy(p => p).ToList();
        var nowVn = VietnamTimeHelper.Format(DateTime.UtcNow);
        state.PortResults.RemoveAll(r => r.TargetId == targetId);
        state.PortResults.Add(new WatchdogPortResult
        {
            TargetId = targetId,
            TargetName = latestTarget.Name,
            HostAddress = latestTarget.HostAddress,
            CheckedAtVn = nowVn,
            Status = "OK",
            OpenPorts = openPorts,
            HighRiskOpenPorts = highRiskPorts,
            Summary = $"Khớp Baseline ({openPorts.Count} cổng mở)"
        });
        PrependEvent(state, new WatchdogEventItem
        {
            TimestampVn = nowVn,
            Category = "Baseline Cổng LAN",
            Severity = "Info",
            TargetName = latestTarget.Name,
            Title = "Đã chốt Baseline cổng chuẩn",
            Details = $"Danh sách cổng mở hợp lệ hiện tại: {label}."
        });
        SaveState(state);

        return (true, $"Đã lưu Baseline chuẩn cho {latestTarget.Name}: [{label}].");
    }

    public (bool Success, string Message) AddSslTarget(string name, string url)
    {
        var cleanUrl = (url ?? string.Empty).Trim();
        if (string.IsNullOrWhiteSpace(cleanUrl))
        {
            return (false, "Vui lòng nhập URL Website/Proxy (VD: https://google.com).");
        }

        if (!cleanUrl.StartsWith("http://", StringComparison.OrdinalIgnoreCase)
            && !cleanUrl.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            cleanUrl = "https://" + cleanUrl;
        }

        if (!Uri.TryCreate(cleanUrl, UriKind.Absolute, out _))
        {
            return (false, "URL không hợp lệ.");
        }

        var settings = GetSettings();
        if (settings.SslTargets.Any(t => string.Equals(t.Url, cleanUrl, StringComparison.OrdinalIgnoreCase)))
        {
            return (false, $"URL {cleanUrl} đã có trong danh sách theo dõi SSL.");
        }

        var cleanName = string.IsNullOrWhiteSpace(name) ? cleanUrl : name.Trim();
        settings.SslTargets.Add(new WatchdogSslTarget
        {
            Name = cleanName,
            Url = cleanUrl,
            AddedAtVn = VietnamTimeHelper.Format(DateTime.UtcNow)
        });
        SaveSettings(settings);
        return (true, $"Đã thêm '{cleanName}' vào danh sách giám sát SSL/Proxy định kỳ.");
    }

    public void RemoveSslTarget(string targetId)
    {
        var settings = GetSettings();
        settings.SslTargets.RemoveAll(t => t.Id == targetId);
        SaveSettings(settings);

        var state = GetState();
        state.SslResults.RemoveAll(r => r.TargetId == targetId);
        SaveState(state);
    }

    public void ClearEvents()
    {
        var state = GetState();
        state.Events.Clear();
        SaveState(state);
    }

    public async Task<(bool Success, string Message)> CaptureLanBaselineAsync(CancellationToken ct = default)
    {
        var devices = await DiscoverCurrentLanDevicesAsync(activePingSweep: true, ct);
        if (devices.Count == 0)
        {
            return (false, "Không tìm thấy thiết bị LAN hoặc bảng ARP đang rỗng trong môi trường hiện tại.");
        }

        var profile = _inspector.GetActiveNetworkProfile();
        foreach (var d in devices)
        {
            d.MacAddress = NormalizeMac(d.MacAddress);
            d.IsRandomizedMac = IsLocallyAdministeredMac(d.MacAddress);
            d.Vendor = ResolveMacVendor(d.MacAddress);
            d.IsGateway = !string.IsNullOrWhiteSpace(profile.GatewayIp)
                          && string.Equals(d.IpAddress, profile.GatewayIp, StringComparison.OrdinalIgnoreCase);
        }

        var settings = GetSettings();
        settings.LanBaselineDevices = devices;
        settings.MonitorLanDevices = true;
        var gwDev = devices.FirstOrDefault(d => d.IsGateway && d.MacAddress != "-");
        if (gwDev != null)
        {
            settings.PinnedGatewayIp = gwDev.IpAddress;
            settings.PinnedGatewayMac = gwDev.MacAddress;
            settings.PinnedGatewayMacsByIp[gwDev.IpAddress] = gwDev.MacAddress;
        }
        SaveSettings(settings);
        _alertCooldown.TryRemove("lan:watchdog", out _);

        var nowVn = VietnamTimeHelper.Format(DateTime.UtcNow);
        var state = GetState();
        state.LanResult = AnalyzeLanDevices(devices, settings, profile.GatewayIp, nowVn);
        state.LastFastArpCheckUtc = DateTime.UtcNow;
        PrependEvent(state, new WatchdogEventItem
        {
            TimestampVn = nowVn,
            Category = "Bảo vệ LAN / ARP",
            Severity = "Info",
            TargetName = "Mạng LAN Nội bộ",
            Title = "Đã chốt Kho MAC Tin cậy & Khóa MAC Gateway",
            Details = $"Ghi nhận {devices.Count} thiết bị tin cậy. Gateway: {(gwDev != null ? $"{gwDev.IpAddress} [{gwDev.MacAddress}]" : "chưa xác định")}."
        });
        SaveState(state);

        return (true, $"Đã lưu Kho MAC Tin cậy gồm {devices.Count} thiết bị" + (gwDev != null ? $" và khóa MAC Gateway ({gwDev.MacAddress})." : "."));
    }

    public (bool Success, string Message) ApproveLanDeviceToBaseline(string ipAddress, string macAddress, string hostname, string? notes = null)
    {
        var cleanIp = (ipAddress ?? string.Empty).Trim();
        var cleanMac = NormalizeMac(macAddress);
        if (string.IsNullOrWhiteSpace(cleanIp) && cleanMac == "-")
        {
            return (false, "Vui lòng nhập ít nhất Địa chỉ MAC hoặc IP thiết bị.");
        }

        var settings = GetSettings();
        // Remove duplicate MAC entry and unban if previously blacklisted.
        // If another trusted MAC previously held this DHCP IP, preserve its trusted MAC and detach the old IP.
        if (cleanMac != "-")
        {
            settings.LanBaselineDevices.RemoveAll(d => string.Equals(NormalizeMac(d.MacAddress), cleanMac, StringComparison.OrdinalIgnoreCase));
            settings.BannedMacDevices.RemoveAll(b => string.Equals(NormalizeMac(b.MacAddress), cleanMac, StringComparison.OrdinalIgnoreCase));
        }
        if (!string.IsNullOrWhiteSpace(cleanIp))
        {
            if (cleanMac != "-")
            {
                foreach (var prev in settings.LanBaselineDevices.Where(d => string.Equals(d.IpAddress, cleanIp, StringComparison.OrdinalIgnoreCase)))
                {
                    prev.IpAddress = "-";
                }
                settings.LanBaselineDevices.RemoveAll(d => NormalizeMac(d.MacAddress) == "-" && d.IpAddress == "-");
            }
            else
            {
                settings.LanBaselineDevices.RemoveAll(d => string.Equals(d.IpAddress, cleanIp, StringComparison.OrdinalIgnoreCase));
            }
        }

        var profile = _inspector.GetActiveNetworkProfile();
        var isGw = !string.IsNullOrWhiteSpace(profile.GatewayIp)
                   && string.Equals(cleanIp, profile.GatewayIp, StringComparison.OrdinalIgnoreCase);

        settings.LanBaselineDevices.Add(new WatchdogLanDeviceBaseline
        {
            IpAddress = string.IsNullOrWhiteSpace(cleanIp) ? "-" : cleanIp,
            MacAddress = cleanMac,
            Hostname = string.IsNullOrWhiteSpace(hostname) ? "-" : hostname.Trim(),
            Vendor = ResolveMacVendor(cleanMac),
            IsRandomizedMac = IsLocallyAdministeredMac(cleanMac),
            IsGateway = isGw,
            Notes = (notes ?? string.Empty).Trim(),
            AddedAtVn = VietnamTimeHelper.Format(DateTime.UtcNow)
        });
        if (isGw && cleanMac != "-")
        {
            settings.PinnedGatewayIp = cleanIp;
            settings.PinnedGatewayMac = cleanMac;
            settings.PinnedGatewayMacsByIp[cleanIp] = cleanMac;
        }
        settings.MonitorLanDevices = true;
        SaveSettings(settings);
        _alertCooldown.TryRemove("lan:watchdog", out _);
        ReevaluateCachedLanState(settings);

        return (true, $"Đã duyệt thiết bị {(string.IsNullOrWhiteSpace(cleanIp) ? "-" : cleanIp)} (MAC: {cleanMac} — {ResolveMacVendor(cleanMac)}) vào Kho MAC Tin cậy.");
    }

    public void RemoveLanBaselineDevice(string ipOrMac)
    {
        var key = (ipOrMac ?? string.Empty).Trim();
        var normMac = NormalizeMac(key);
        var settings = GetSettings();
        settings.LanBaselineDevices.RemoveAll(d =>
            string.Equals(d.IpAddress, key, StringComparison.OrdinalIgnoreCase)
            || (normMac != "-" && string.Equals(NormalizeMac(d.MacAddress), normMac, StringComparison.OrdinalIgnoreCase)));
        SaveSettings(settings);
        ReevaluateCachedLanState(settings);
    }

    public bool IsDueForScheduledRun()
    {
        var settings = GetSettings();
        var hasLanWatch = settings.MonitorLanDevices && settings.LanBaselineDevices.Count > 0;
        if (!settings.Enabled || (settings.PortTargets.Count == 0 && settings.SslTargets.Count == 0 && !hasLanWatch))
        {
            return false;
        }

        var state = GetState();
        if (!state.LastCheckedAtUtc.HasValue)
        {
            return true;
        }

        return (DateTime.UtcNow - state.LastCheckedAtUtc.Value).TotalMinutes >= settings.CheckIntervalMinutes;
    }

    public async Task<SecurityWatchdogState> RunWatchdogCycleAsync(string triggerSource, CancellationToken ct = default)
    {
        await _scanLock.WaitAsync(ct);
        try
        {
            var sw = Stopwatch.StartNew();
            var settings = GetSettings();
            var prevState = GetState();
            var nowUtc = DateTime.UtcNow;
            var nowVn = VietnamTimeHelper.Format(nowUtc);

            var nextPortResults = new List<WatchdogPortResult>();
            var nextSslResults = new List<WatchdogSslResult>();
            var newEvents = new List<WatchdogEventItem>();

            foreach (var target in settings.PortTargets)
            {
                ct.ThrowIfCancellationRequested();
                var prevPort = prevState.PortResults.FirstOrDefault(r => r.TargetId == target.Id);
                var (res, ev) = await CheckPortTargetAsync(target, prevPort, settings, ct);
                nextPortResults.Add(res);
                if (ev != null)
                {
                    newEvents.Add(ev);
                }
            }

            foreach (var target in settings.SslTargets)
            {
                ct.ThrowIfCancellationRequested();
                var prevSsl = prevState.SslResults.FirstOrDefault(r => r.TargetId == target.Id);
                var (res, ev) = await CheckSslTargetAsync(target, prevSsl, settings, ct);
                nextSslResults.Add(res);
                if (ev != null)
                {
                    newEvents.Add(ev);
                }
            }

            var lanResult = prevState.LanResult;
            if (settings.MonitorLanDevices || settings.EnableFastArpGuard)
            {
                var (nextLan, lanEv) = await CheckLanBaselineAsync(settings, prevState.LanResult, ct);
                lanResult = nextLan;
                if (lanEv != null)
                {
                    newEvents.Add(lanEv);
                }
            }

            sw.Stop();

            var updatedState = new SecurityWatchdogState
            {
                LastCheckedAtUtc = nowUtc,
                LastCheckedAtVn = nowVn,
                LastFastArpCheckUtc = nowUtc,
                LastRunTrigger = triggerSource,
                LastRunDurationMs = sw.ElapsedMilliseconds,
                TotalRunsCount = prevState.TotalRunsCount + 1,
                PortResults = nextPortResults,
                SslResults = nextSslResults,
                LanResult = lanResult,
                Events = prevState.Events.ToList()
            };

            foreach (var ev in newEvents.AsEnumerable().Reverse())
            {
                PrependEvent(updatedState, ev);
            }

            SaveState(updatedState);
            return updatedState;
        }
        finally
        {
            _scanLock.Release();
        }
    }

    private async Task<(WatchdogPortResult Result, WatchdogEventItem? Event)> CheckPortTargetAsync(
        WatchdogPortTarget target,
        WatchdogPortResult? previous,
        SecurityWatchdogSettings settings,
        CancellationToken ct)
    {
        var audit = await _auditService.RunPortAuditAsync(target.HostAddress, ct);
        var nowVn = VietnamTimeHelper.Format(DateTime.UtcNow);

        if (!string.IsNullOrEmpty(audit.ErrorMessage))
        {
            var errRes = new WatchdogPortResult
            {
                TargetId = target.Id,
                TargetName = target.Name,
                HostAddress = target.HostAddress,
                CheckedAtVn = nowVn,
                Status = "Critical",
                Summary = audit.ErrorMessage
            };
            var ev = await MaybeNotifyEventAsync(
                $"port:{target.Id}",
                $"err:{audit.ErrorMessage}",
                "Cổng LAN",
                "Critical",
                target.Name,
                "Lỗi quét cổng thiết bị",
                audit.ErrorMessage,
                settings,
                isRecovery: false,
                ct);
            return (errRes, ev);
        }

        var openItems = audit.Items.Where(i => i.IsOpen).ToList();
        var openPorts = openItems.Select(i => i.Port).OrderBy(p => p).ToList();
        var highRiskPorts = openItems.Where(i => i.RiskLevel == "Cao").Select(i => i.Port).OrderBy(p => p).ToList();
        var newlyOpened = target.HasBaseline
            ? openPorts.Except(target.BaselinePorts).OrderBy(p => p).ToList()
            : new List<int>();

        var result = new WatchdogPortResult
        {
            TargetId = target.Id,
            TargetName = target.Name,
            HostAddress = target.HostAddress,
            CheckedAtVn = nowVn,
            OpenPorts = openPorts,
            NewlyOpenedPorts = newlyOpened,
            HighRiskOpenPorts = highRiskPorts
        };

        if (newlyOpened.Count > 0)
        {
            var anyCritical = openItems.Any(i => newlyOpened.Contains(i.Port) && i.RiskLevel == "Cao");
            var sev = anyCritical ? "Critical" : "Warning";
            var newLabels = openItems
                .Where(i => newlyOpened.Contains(i.Port))
                .Select(i => $"{i.Port} ({i.ServiceName} - {i.RiskLevel})");
            var details = $"Thiết bị {target.HostAddress} vừa mở thêm cổng so với Baseline: {string.Join(", ", newLabels)}.";

            result.Status = sev;
            result.Summary = details;

            var ev = await MaybeNotifyEventAsync(
                $"port:{target.Id}",
                $"new:{string.Join(",", newlyOpened)}",
                "Cổng LAN",
                sev,
                target.Name,
                "Phát hiện cổng lạ mới mở so với Baseline!",
                details,
                settings,
                isRecovery: false,
                ct);
            return (result, ev);
        }

        if (!target.HasBaseline && highRiskPorts.Count > 0)
        {
            var labels = openItems.Where(i => i.RiskLevel == "Cao").Select(i => $"{i.Port} ({i.ServiceName})");
            var details = $"Chưa lưu Baseline; phát hiện cổng rủi ro cao đang mở tại {target.HostAddress}: {string.Join(", ", labels)}.";
            result.Status = "Warning";
            result.Summary = details;

            var ev = await MaybeNotifyEventAsync(
                $"port:{target.Id}",
                $"high:{string.Join(",", highRiskPorts)}",
                "Cổng LAN",
                "Warning",
                target.Name,
                "Cảnh báo cổng rủi ro cao đang mở",
                details,
                settings,
                isRecovery: false,
                ct);
            return (result, ev);
        }

        result.Status = "OK";
        result.Summary = target.HasBaseline
            ? $"Khớp Baseline ({openPorts.Count} cổng mở)"
            : $"An toàn ({openPorts.Count} cổng mở, chưa lưu Baseline)";

        WatchdogEventItem? recoveryEv = null;
        if (previous != null && previous.Status is "Critical" or "Warning")
        {
            recoveryEv = await MaybeNotifyEventAsync(
                $"port:{target.Id}",
                "recovered",
                "Cổng LAN",
                "Info",
                target.Name,
                "Cổng LAN đã trở về trạng thái an toàn",
                $"Các cổng cảnh báo trên {target.HostAddress} đã được đóng khớp Baseline.",
                settings,
                isRecovery: true,
                ct);
        }

        return (result, recoveryEv);
    }

    private async Task<(WatchdogSslResult Result, WatchdogEventItem? Event)> CheckSslTargetAsync(
        WatchdogSslTarget target,
        WatchdogSslResult? previous,
        SecurityWatchdogSettings settings,
        CancellationToken ct)
    {
        var audit = await _auditService.RunProxyHttpSslAuditAsync(target.Url, explicitProxyRaw: null, ct);
        var nowVn = VietnamTimeHelper.Format(DateTime.UtcNow);
        var isHttpsUrl = target.Url.StartsWith("https://", StringComparison.OrdinalIgnoreCase);

        var result = new WatchdogSslResult
        {
            TargetId = target.Id,
            TargetName = target.Name,
            Url = target.Url,
            CheckedAtVn = nowVn,
            StatusCode = audit.StatusCode,
            ResponseTimeMs = audit.ResponseTimeMs,
            HasSsl = audit.HasSsl,
            SslDaysRemaining = audit.SslDaysRemaining,
            SslValidToVn = string.IsNullOrEmpty(audit.SslValidToVn) ? "-" : audit.SslValidToVn,
            SslIssuer = string.IsNullOrEmpty(audit.SslIssuer) ? "-" : audit.SslIssuer,
            LeakHeadersCount = audit.LeakHeaders.Count,
            MissingSecurityHeadersCount = audit.MissingSecurityHeaders.Count
        };

        if (!string.IsNullOrEmpty(audit.ErrorMessage))
        {
            result.Status = "Critical";
            result.Summary = audit.ErrorMessage;
            var ev = await MaybeNotifyEventAsync(
                $"ssl:{target.Id}",
                $"down:{audit.ErrorMessage}",
                "SSL / Website",
                "Critical",
                target.Name,
                "Không thể kết nối Website / Proxy",
                audit.ErrorMessage,
                settings,
                isRecovery: false,
                ct);
            return (result, ev);
        }

        if (audit.StatusCode >= 500)
        {
            var details = $"Website {target.Url} trả về mã lỗi máy chủ HTTP {audit.StatusCode}.";
            result.Status = "Critical";
            result.Summary = details;
            var ev = await MaybeNotifyEventAsync(
                $"ssl:{target.Id}",
                $"http:{audit.StatusCode}",
                "SSL / Website",
                "Critical",
                target.Name,
                $"Website báo lỗi HTTP {audit.StatusCode}",
                details,
                settings,
                isRecovery: false,
                ct);
            return (result, ev);
        }

        if (isHttpsUrl && (!audit.HasSsl || audit.HasSslPolicyError || audit.SslDaysRemaining < 0))
        {
            var details = $"URL HTTPS {target.Url}: {audit.SslStatusText} (Hết hạn: {result.SslValidToVn}).";
            result.Status = "Critical";
            result.Summary = details;
            var ev = await MaybeNotifyEventAsync(
                $"ssl:{target.Id}",
                $"sslcrit:{audit.SslStatusText}",
                "SSL / Website",
                "Critical",
                target.Name,
                "Lỗi hoặc hết hạn chứng chỉ SSL/TLS",
                details,
                settings,
                isRecovery: false,
                ct);
            return (result, ev);
        }

        if (audit.HasSsl && audit.SslDaysRemaining <= settings.SslExpiryWarningDays)
        {
            var details = $"Chứng chỉ SSL của {target.Url} chỉ còn {audit.SslDaysRemaining} ngày (hết hạn {result.SslValidToVn}, ngưỡng {settings.SslExpiryWarningDays} ngày).";
            result.Status = "Warning";
            result.Summary = details;
            var ev = await MaybeNotifyEventAsync(
                $"ssl:{target.Id}",
                $"sslexp:{audit.SslDaysRemaining}",
                "SSL / Website",
                "Warning",
                target.Name,
                "Chứng chỉ SSL sắp hết hạn",
                details,
                settings,
                isRecovery: false,
                ct);
            return (result, ev);
        }

        result.Status = "OK";
        result.Summary = audit.HasSsl
            ? $"HTTP {audit.StatusCode} ({audit.ResponseTimeMs} ms) • SSL còn {audit.SslDaysRemaining} ngày"
            : $"HTTP {audit.StatusCode} ({audit.ResponseTimeMs} ms) • Không dùng HTTPS";

        WatchdogEventItem? recoveryEv = null;
        if (previous != null && previous.Status is "Critical" or "Warning")
        {
            recoveryEv = await MaybeNotifyEventAsync(
                $"ssl:{target.Id}",
                "recovered",
                "SSL / Website",
                "Info",
                target.Name,
                "Website / Chứng chỉ SSL đã khôi phục ổn định",
                result.Summary,
                settings,
                isRecovery: true,
                ct);
        }

        return (result, recoveryEv);
    }

    private async Task<WatchdogEventItem?> MaybeNotifyEventAsync(
        string targetKey,
        string signature,
        string category,
        string severity,
        string targetName,
        string title,
        string details,
        SecurityWatchdogSettings settings,
        bool isRecovery,
        CancellationToken ct)
    {
        var now = DateTime.UtcNow;
        var shouldSendTelegram = settings.NotifyTelegram;
        var recordEvent = true;

        if (_alertCooldown.TryGetValue(targetKey, out var last))
        {
            var sameIssue = string.Equals(last.Signature, signature, StringComparison.Ordinal);
            if (sameIssue && !isRecovery)
            {
                recordEvent = false;
                shouldSendTelegram = shouldSendTelegram && (now - last.SentUtc).TotalMinutes >= settings.AlertCooldownMinutes;
            }
        }

        var telegramSent = false;
        if (shouldSendTelegram)
        {
            var (ok, _) = await _telegramService.NotifySecurityWatchdogAlertAsync(
                severity,
                targetName,
                title,
                details,
                isRecovery,
                ct);
            telegramSent = ok;
            _alertCooldown[targetKey] = (signature, now);
            if (ok)
            {
                recordEvent = true;
            }
        }
        else if (isRecovery || !_alertCooldown.ContainsKey(targetKey))
        {
            _alertCooldown[targetKey] = (signature, now);
        }

        if (!recordEvent)
        {
            return null;
        }

        return new WatchdogEventItem
        {
            TimestampVn = VietnamTimeHelper.Format(now),
            Category = category,
            Severity = severity,
            TargetName = targetName,
            Title = title,
            Details = details,
            TelegramSent = telegramSent
        };
    }

    private void SaveState(SecurityWatchdogState state)
    {
        if (state.Events.Count > MaxStoredEvents)
        {
            state.Events = state.Events.Take(MaxStoredEvents).ToList();
        }

        lock (_fileLock)
        {
            _cachedState = state;
            var json = JsonSerializer.Serialize(state, JsonOptions);
            File.WriteAllText(_stateFilePath, json);
        }
    }

    private static void PrependEvent(SecurityWatchdogState state, WatchdogEventItem ev)
    {
        state.Events.Insert(0, ev);
        if (state.Events.Count > MaxStoredEvents)
        {
            state.Events.RemoveRange(MaxStoredEvents, state.Events.Count - MaxStoredEvents);
        }
    }

    private async Task<List<WatchdogLanDeviceBaseline>> DiscoverCurrentLanDevicesAsync(bool activePingSweep, CancellationToken ct)
    {
        var nowVn = VietnamTimeHelper.Format(DateTime.UtcNow);
        var byIp = new Dictionary<string, WatchdogLanDeviceBaseline>(StringComparer.OrdinalIgnoreCase);

        if (activePingSweep)
        {
            var discovered = await _inspector.DiscoverLanDevicesAsync(new HashSet<string>(), ct);
            foreach (var d in discovered)
            {
                byIp[d.IpAddress] = new WatchdogLanDeviceBaseline
                {
                    IpAddress = d.IpAddress,
                    MacAddress = string.IsNullOrWhiteSpace(d.MacAddress) ? "-" : d.MacAddress.ToUpperInvariant(),
                    Hostname = string.IsNullOrWhiteSpace(d.Hostname) ? d.RoleHint : d.Hostname,
                    AddedAtVn = nowVn
                };
            }
        }

        var arp = await _inspector.GetCurrentArpTableAsync(ct);
        foreach (var kv in arp)
        {
            if (byIp.TryGetValue(kv.Key, out var existing))
            {
                if (existing.MacAddress == "-" && !string.IsNullOrWhiteSpace(kv.Value))
                {
                    existing.MacAddress = kv.Value.ToUpperInvariant();
                }
            }
            else
            {
                byIp[kv.Key] = new WatchdogLanDeviceBaseline
                {
                    IpAddress = kv.Key,
                    MacAddress = kv.Value.ToUpperInvariant(),
                    Hostname = "Thiết bị trong bảng ARP",
                    AddedAtVn = nowVn
                };
            }
        }

        // Include local machine's active IPv4 NIC MAC cleanly so it is never flagged as MAC-less or rogue
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces()
                         .Where(n => n.OperationalStatus == OperationalStatus.Up
                                     && n.NetworkInterfaceType != NetworkInterfaceType.Loopback
                                     && n.NetworkInterfaceType != NetworkInterfaceType.Tunnel))
            {
                var macBytes = nic.GetPhysicalAddress().GetAddressBytes();
                var localMac = macBytes.Length == 6
                    ? string.Join("-", macBytes.Select(b => b.ToString("X2")))
                    : "-";
                if (localMac == "-") continue;

                foreach (var uni in nic.GetIPProperties().UnicastAddresses
                             .Where(u => u.Address.AddressFamily == AddressFamily.InterNetwork))
                {
                    var ip = uni.Address.ToString();
                    byIp[ip] = new WatchdogLanDeviceBaseline
                    {
                        IpAddress = ip,
                        MacAddress = localMac,
                        Hostname = Environment.MachineName,
                        AddedAtVn = nowVn
                    };
                }
            }
        }
        catch
        {
            // Ignore local adapter read failures in restricted environments.
        }

        return byIp.Values
            .OrderBy(d => d.IpAddress)
            .ToList();
    }

    private async Task<(WatchdogLanCheckResult Result, WatchdogEventItem? Event)> CheckLanBaselineAsync(
        SecurityWatchdogSettings settings,
        WatchdogLanCheckResult? previous,
        CancellationToken ct)
    {
        var nowVn = VietnamTimeHelper.Format(DateTime.UtcNow);
        var currentDevices = await DiscoverCurrentLanDevicesAsync(settings.LanActivePingSweep, ct);
        var profile = _inspector.GetActiveNetworkProfile();

        if (currentDevices.Count == 0)
        {
            return (new WatchdogLanCheckResult
            {
                CheckedAtVn = nowVn,
                LastFastArpCheckVn = nowVn,
                Status = "Warning",
                GatewayIp = string.IsNullOrWhiteSpace(profile.GatewayIp) ? "-" : profile.GatewayIp,
                PinnedGatewayMac = NormalizeMac(settings.PinnedGatewayMac),
                BaselineCount = settings.LanBaselineDevices.Count,
                CurrentDetectedCount = 0,
                Summary = "Không đọc được thiết bị nào trên LAN/ARP trong lượt quét này."
            }, null);
        }

        // Auto-pin Gateway MAC on first discovery for THIS Gateway IP if not yet pinned
        if (!string.IsNullOrWhiteSpace(profile.GatewayIp)
            && string.IsNullOrWhiteSpace(ResolvePinnedMacForGateway(settings, profile.GatewayIp)))
        {
            var gwDev = currentDevices.FirstOrDefault(d =>
                string.Equals(d.IpAddress, profile.GatewayIp, StringComparison.OrdinalIgnoreCase)
                && NormalizeMac(d.MacAddress) != "-");
            if (gwDev != null)
            {
                var gwMac = NormalizeMac(gwDev.MacAddress);
                settings.PinnedGatewayIp = profile.GatewayIp;
                settings.PinnedGatewayMac = gwMac;
                settings.PinnedGatewayMacsByIp[profile.GatewayIp] = gwMac;
                SaveSettings(settings);
            }
        }

        var result = AnalyzeLanDevices(currentDevices, settings, profile.GatewayIp, nowVn);
        var ev = await NotifyAndSyncLanFindingsAsync(result, previous, settings, ct);
        return (result, ev);
    }

    private static SecurityWatchdogSettings NormalizeSettings(SecurityWatchdogSettings s)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (s.PinnedGatewayMacsByIp != null)
        {
            foreach (var kv in s.PinnedGatewayMacsByIp)
            {
                var ip = (kv.Key ?? string.Empty).Trim();
                var mac = NormalizeMac(kv.Value);
                if (!string.IsNullOrWhiteSpace(ip) && mac != "-")
                {
                    map[ip] = mac;
                }
            }
        }

        var legacyGwIp = (s.PinnedGatewayIp ?? string.Empty).Trim();
        var legacyGwMac = NormalizeMac(s.PinnedGatewayMac);
        if (!string.IsNullOrWhiteSpace(legacyGwIp) && legacyGwMac != "-" && !map.ContainsKey(legacyGwIp))
        {
            map[legacyGwIp] = legacyGwMac;
        }

        return new SecurityWatchdogSettings
        {
            Enabled = s.Enabled,
            CheckIntervalMinutes = Math.Clamp(s.CheckIntervalMinutes, 1, 1440),
            SslExpiryWarningDays = Math.Clamp(s.SslExpiryWarningDays, 1, 90),
            AlertCooldownMinutes = Math.Clamp(s.AlertCooldownMinutes, 5, 1440),
            NotifyTelegram = s.NotifyTelegram,
            MonitorLanDevices = s.MonitorLanDevices,
            LanActivePingSweep = s.LanActivePingSweep,
            EnableFastArpGuard = s.EnableFastArpGuard,
            FastArpIntervalSeconds = Math.Clamp(s.FastArpIntervalSeconds <= 0 ? 30 : s.FastArpIntervalSeconds, 15, 300),
            IgnoreRandomizedMacAlerts = s.IgnoreRandomizedMacAlerts,
            SyncAlertsToIncidents = s.SyncAlertsToIncidents,
            PinnedGatewayIp = legacyGwIp,
            PinnedGatewayMac = legacyGwMac == "-" ? string.Empty : legacyGwMac,
            PinnedGatewayMacsByIp = map,
            PortTargets = s.PortTargets ?? new List<WatchdogPortTarget>(),
            SslTargets = s.SslTargets ?? new List<WatchdogSslTarget>(),
            LanBaselineDevices = s.LanBaselineDevices ?? new List<WatchdogLanDeviceBaseline>(),
            BannedMacDevices = s.BannedMacDevices ?? new List<WatchdogBannedMacItem>()
        };
    }
}
