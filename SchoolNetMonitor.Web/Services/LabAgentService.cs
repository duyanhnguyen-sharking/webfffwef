using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using SchoolNetMonitor.Web.Data;
using SchoolNetMonitor.Web.Models;

namespace SchoolNetMonitor.Web.Services;

/// <summary>
/// Quản lý tập trung tín hiệu từ các LabAgent cài trên máy con ở nhiều Phòng thi / VLAN khác nhau:
/// Bắt hành vi cắm USB, chia mạng 4G RNDIS hoặc tự ý tắt cấu hình Forward Proxy :8888 trên máy thí sinh.
/// </summary>
public class LabAgentService
{
    private const int MaxStoredEvents = 200;
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    private readonly string _settingsPath;
    private readonly string _statePath;
    private readonly SchoolNetProxyService _proxyService;
    private readonly TelegramAlertService _telegramService;
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly ILogger<LabAgentService> _logger;
    private readonly object _lock = new();
    private readonly ConcurrentDictionary<string, (string Reason, DateTime SentUtc)> _cooldown = new(StringComparer.OrdinalIgnoreCase);

    private LabAgentSettings? _cachedSettings;
    private LabAgentPersistentState? _cachedState;

    public event Action? OnStateChanged;

    public LabAgentService(
        IWebHostEnvironment env,
        SchoolNetProxyService proxyService,
        TelegramAlertService telegramService,
        IServiceScopeFactory scopeFactory,
        ILogger<LabAgentService> logger)
    {
        var appData = Path.Combine(env.ContentRootPath, "App_Data");
        Directory.CreateDirectory(appData);
        _settingsPath = Path.Combine(appData, "lab-agent-settings.json");
        _statePath = Path.Combine(appData, "lab-agent-state.json");

        _proxyService = proxyService;
        _telegramService = telegramService;
        _scopeFactory = scopeFactory;
        _logger = logger;

        if (!File.Exists(_settingsPath))
        {
            SaveSettings(new LabAgentSettings());
        }
    }

    public LabAgentSettings GetSettings()
    {
        lock (_lock)
        {
            if (_cachedSettings != null) return CloneSettings(_cachedSettings);

            if (!File.Exists(_settingsPath))
            {
                _cachedSettings = new LabAgentSettings();
                if (string.IsNullOrWhiteSpace(_cachedSettings.SharedApiKey))
            {
                _cachedSettings.SharedApiKey = GenerateRandomApiKey();
                File.WriteAllText(_settingsPath, JsonSerializer.Serialize(_cachedSettings, JsonOptions), Encoding.UTF8);
            }

            return CloneSettings(_cachedSettings);
            }

            try
            {
                var json = File.ReadAllText(_settingsPath, Encoding.UTF8);
                _cachedSettings = JsonSerializer.Deserialize<LabAgentSettings>(json) ?? new LabAgentSettings();
            }
            catch
            {
                _cachedSettings = new LabAgentSettings();
            }

            if (string.IsNullOrWhiteSpace(_cachedSettings.SharedApiKey))
            {
                _cachedSettings.SharedApiKey = GenerateRandomApiKey();
                File.WriteAllText(_settingsPath, JsonSerializer.Serialize(_cachedSettings, JsonOptions), Encoding.UTF8);
            }

            return CloneSettings(_cachedSettings);
        }
    }

    public static string GenerateRandomApiKey()
        => $"snm-{Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant()}";

    public void SaveSettings(LabAgentSettings settings)
    {
        settings.SharedApiKey = string.IsNullOrWhiteSpace(settings.SharedApiKey)
            ? GenerateRandomApiKey()
            : settings.SharedApiKey.Trim();
        settings.HeartbeatTimeoutSeconds = Math.Clamp(settings.HeartbeatTimeoutSeconds, 15, 600);
        settings.ExpectedProxyPort = string.IsNullOrWhiteSpace(settings.ExpectedProxyPort) ? "8888" : settings.ExpectedProxyPort.Trim();

        lock (_lock)
        {
            _cachedSettings = CloneSettings(settings);
            File.WriteAllText(_settingsPath, JsonSerializer.Serialize(_cachedSettings, JsonOptions), Encoding.UTF8);
        }
        OnStateChanged?.Invoke();
    }

    public bool IsExamModeEffective(LabAgentSettings? cfg = null)
    {
        var s = cfg ?? GetSettings();
        if (s.ExamStrictMode) return true;
        return s.LinkWithProxyExamMode && _proxyService.GetSettings().ExamModeEnabled;
    }

    public bool ValidateApiKey(string? providedKey)
    {
        if (string.IsNullOrWhiteSpace(providedKey))
        {
            return false;
        }

        var expected = GetSettings().SharedApiKey;
        if (string.IsNullOrWhiteSpace(expected))
        {
            return false;
        }

        var a = Encoding.UTF8.GetBytes(providedKey.Trim());
        var b = Encoding.UTF8.GetBytes(expected);
        return CryptographicOperations.FixedTimeEquals(a, b);
    }

    public (List<LabWorkstationState> Workstations, List<LabAgentEventItem> Events) GetSnapshot()
    {
        var cfg = GetSettings();
        var nowUtc = DateTime.UtcNow;

        lock (_lock)
        {
            var state = LoadStateInternal();
            foreach (var ws in state.Workstations)
            {
                if ((nowUtc - ws.LastHeartbeatUtc).TotalSeconds > cfg.HeartbeatTimeoutSeconds && ws.Status != "Violation")
                {
                    ws.Status = "Offline";
                }
            }

            return (
                state.Workstations
                    .OrderByDescending(w => w.Status == "Violation")
                    .ThenBy(w => w.LabRoom)
                    .ThenBy(w => w.SeatCode)
                    .ToList(),
                state.Events.ToList()
            );
        }
    }

    public int GetActiveViolationCount()
    {
        var (ws, _) = GetSnapshot();
        return ws.Count(w => w.Status == "Violation");
    }

    public async Task<LabWorkstationState> ProcessHeartbeatAsync(
        LabAgentHeartbeatDto dto,
        string remoteIpFallback,
        CancellationToken ct = default)
    {
        var cfg = GetSettings();
        var examMode = IsExamModeEffective(cfg);
        var nowUtc = DateTime.UtcNow;
        var nowVn = VietnamTimeHelper.Format(nowUtc);

        var host = string.IsNullOrWhiteSpace(dto.Hostname) ? "LAB-PC" : dto.Hostname.Trim().ToUpperInvariant();
        var ip = string.IsNullOrWhiteSpace(dto.IpAddress) ? remoteIpFallback : dto.IpAddress.Trim();
        var room = string.IsNullOrWhiteSpace(dto.LabRoom) ? "Phòng Lab Mặc định" : dto.LabRoom.Trim();
        var seat = string.IsNullOrWhiteSpace(dto.SeatCode) ? host : dto.SeatCode.Trim();
        var wsId = $"{room}:{host}".ToUpperInvariant();

        var violations = new List<string>();
        if (dto.UsbRndisDetected)
        {
            violations.Add("Cắm cáp chia mạng 4G Điện thoại (USB RNDIS) lách mạng phòng thi");
        }

        if (dto.RemovableUsbCount > 0 && (examMode || cfg.ForbidUsbInExamMode))
        {
            var usbDesc = string.IsNullOrWhiteSpace(dto.UsbSummary) ? $"{dto.RemovableUsbCount} USB rời" : dto.UsbSummary;
            violations.Add($"Cắm USB lưu trữ ({usbDesc})");
        }

        if (examMode && cfg.RequireProxyInExamMode)
        {
            var hasExpectedProxy = dto.SystemProxyEnabled
                                   && !string.IsNullOrWhiteSpace(dto.SystemProxyServer)
                                   && dto.SystemProxyServer.Contains($":{cfg.ExpectedProxyPort}", StringComparison.OrdinalIgnoreCase);
            if (!hasExpectedProxy)
            {
                violations.Add($"Thí sinh tự ý TẮT hoặc đổi Forward Proxy :{cfg.ExpectedProxyPort} trên máy trạm");
            }
        }

        if (dto.ForbiddenProcesses != null && dto.ForbiddenProcesses.Count > 0)
        {
            violations.Add($"Mở phần mềm bị cấm ({string.Join(", ", dto.ForbiddenProcesses.Take(3))})");
        }

        var isViolation = violations.Count > 0;
        var reasonText = isViolation ? string.Join(" | ", violations) : string.Empty;

        LabWorkstationState wsEntry;
        bool wasViolationBefore = false;

        lock (_lock)
        {
            var state = LoadStateInternal();
            var existing = state.Workstations.FirstOrDefault(w => string.Equals(w.WorkstationId, wsId, StringComparison.OrdinalIgnoreCase));
            if (existing == null)
            {
                existing = new LabWorkstationState { WorkstationId = wsId };
                state.Workstations.Add(existing);
            }
            else
            {
                wasViolationBefore = existing.Status == "Violation";
            }

            existing.LabRoom = room;
            existing.SeatCode = seat;
            existing.VlanId = dto.VlanId;
            existing.Hostname = host;
            existing.IpAddress = ip;
            existing.MacAddress = SecurityWatchdogService.NormalizeMac(dto.MacAddress);
            existing.OsUser = string.IsNullOrWhiteSpace(dto.OsUser) ? "-" : dto.OsUser.Trim();
            existing.SystemProxyEnabled = dto.SystemProxyEnabled;
            existing.SystemProxyServer = string.IsNullOrWhiteSpace(dto.SystemProxyServer) ? "Tắt (Direct)" : dto.SystemProxyServer.Trim();
            existing.RemovableUsbCount = Math.Max(0, dto.RemovableUsbCount);
            existing.UsbSummary = (dto.UsbSummary ?? string.Empty).Trim();
            existing.UsbRndisDetected = dto.UsbRndisDetected;
            existing.ForbiddenProcesses = dto.ForbiddenProcesses ?? new List<string>();
            existing.Status = isViolation ? "Violation" : "Online";
            existing.ViolationReason = reasonText;
            existing.LastHeartbeatUtc = nowUtc;
            existing.LastHeartbeatVn = nowVn;

            if (isViolation && (!wasViolationBefore || !_cooldown.TryGetValue(wsId, out var prev) || prev.Reason != reasonText))
            {
                state.Events.Insert(0, new LabAgentEventItem
                {
                    TimestampVn = nowVn,
                    Severity = "Critical",
                    LabRoom = room,
                    WorkstationLabel = $"{seat} ({host} • {ip})",
                    Title = "Phát hiện vi phạm quy chế trên máy trạm phòng thi!",
                    Details = reasonText
                });
                if (state.Events.Count > MaxStoredEvents) state.Events = state.Events.Take(MaxStoredEvents).ToList();
            }
            else if (!isViolation && wasViolationBefore)
            {
                state.Events.Insert(0, new LabAgentEventItem
                {
                    TimestampVn = nowVn,
                    Severity = "Info",
                    LabRoom = room,
                    WorkstationLabel = $"{seat} ({host} • {ip})",
                    Title = "Máy trạm phòng thi đã khắc phục vi phạm",
                    Details = "Đã rút USB và bật đúng Forward Proxy phòng thi."
                });
                if (state.Events.Count > MaxStoredEvents) state.Events = state.Events.Take(MaxStoredEvents).ToList();
            }

            SaveStateInternal(state);
            wsEntry = existing;
        }

        OnStateChanged?.Invoke();

        if (isViolation)
        {
            await NotifyAndSyncViolationAsync(wsEntry, cfg, ct);
        }
        else if (wasViolationBefore)
        {
            _cooldown.TryRemove(wsId, out _);
            if (cfg.SyncAlertsToIncidents && GetActiveViolationCount() == 0)
            {
                await ResolveAllLabAgentIncidentsAsync(ct);
            }
        }

        return wsEntry;
    }

    public void RemoveWorkstation(string workstationId)
    {
        lock (_lock)
        {
            var state = LoadStateInternal();
            state.Workstations.RemoveAll(w => string.Equals(w.WorkstationId, workstationId, StringComparison.OrdinalIgnoreCase));
            SaveStateInternal(state);
        }
        OnStateChanged?.Invoke();
    }

    public void ClearAll()
    {
        lock (_lock)
        {
            var state = new LabAgentPersistentState();
            SaveStateInternal(state);
        }
        _cooldown.Clear();
        OnStateChanged?.Invoke();
    }

    public string BuildPowerShellAgentScript(string serverBaseUrl, string defaultRoom = "Phòng Lab B201", int defaultVlan = 20)
    {
        var cfg = GetSettings();
        var cleanUrl = (serverBaseUrl ?? "https://localhost:7150").TrimEnd('/');
        return $$"""
            # =====================================================================
            # SchoolNetMonitor — LabAgent Giám sát Máy trạm Phòng thi (100% Chỉ Đọc)
            # Triển khai trên các máy con Windows 10/11 qua GPO / Task Scheduler
            # =====================================================================
            param(
                [string]$ServerUrl = "{{cleanUrl}}",
                [string]$ApiKey    = "{{cfg.SharedApiKey}}",
                [string]$LabRoom   = "{{defaultRoom}}",
                [string]$SeatCode  = $env:COMPUTERNAME,
                [int]$VlanId       = {{defaultVlan}},
                [int]$IntervalSec  = 5
            )

            # Cho phép kết nối HTTPS chứng chỉ nội bộ (Self-Signed) của máy chủ trường học
            add-type @"
            using System.Net;
            using System.Security.Cryptography.X509Certificates;
            public class TrustAllCertsPolicy : ICertificatePolicy {
                public bool CheckValidationResult(ServicePoint srvPoint, X509Certificate certificate, WebRequest request, int certificateProblem) { return true; }
            }
            "@ -ErrorAction SilentlyContinue
            [System.Net.ServicePointManager]::CertificatePolicy = New-Object TrustAllCertsPolicy
            [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12
            # Gửi heartbeat trực tiếp về máy chủ SOC (bỏ qua System Proxy :8888 để không bị vòng lặp Proxy)
            [System.Net.WebRequest]::DefaultWebProxy = New-Object System.Net.WebProxy

            Write-Host "[SchoolNetMonitor LabAgent] Đang bảo vệ máy $SeatCode ($LabRoom) -> $ServerUrl ..." -ForegroundColor Cyan

            while ($true) {
                try {
                    # 1. Đọc danh sách USB lưu trữ rời (cả USB rời Removable lẫn ổ cứng USB / USB ảo VirtualBox)
                    $usbDrives = [System.IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq 'Removable' }
                    $usbCount = @($usbDrives).Count
                    $usbSummary = ($usbDrives | ForEach-Object {
                        if ($_.IsReady) { "$($_.Name) ($($_.VolumeLabel) $([math]::Round($_.TotalSize/1GB,1))GB)" } else { "$($_.Name)" }
                    }) -join ", "

                    if ($usbCount -eq 0) {
                        $usbDisks = @(Get-CimInstance Win32_DiskDrive -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceType -eq 'USB' })
                        if ($usbDisks.Count -gt 0) {
                            $usbCount = $usbDisks.Count
                            $usbSummary = ($usbDisks | ForEach-Object {
                                $gb = if ($_.Size) { "$([math]::Round($_.Size/1GB,2))GB" } else { "USB" }
                                "$($_.Model) ($gb)"
                            }) -join ", "
                        }
                    }

                    # 2. Kiểm tra cáp chia mạng 4G Điện thoại (USB RNDIS)
                    $rndis = [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() |
                        Where-Object { $_.OperationalStatus -eq 'Up' -and ($_.Description -match 'RNDIS|Remote NDIS|USB Ethernet') }
                    $hasRndis = (@($rndis).Count -gt 0)

                    # 3. Kiểm tra thí sinh có tự ý tắt Forward Proxy :{{cfg.ExpectedProxyPort}} của phòng thi không
                    $reg = Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ErrorAction SilentlyContinue
                    $proxyEnabled = ($reg.ProxyEnable -eq 1)
                    $proxyServer  = [string]$reg.ProxyServer

                    # 4. Lấy IP & MAC thật của máy con
                    $activeNic = [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() |
                        Where-Object { $_.OperationalStatus -eq 'Up' -and $_.NetworkInterfaceType -ne 'Loopback' } | Select-Object -First 1
                    $ip = "127.0.0.1"
                    $mac = "-"
                    if ($activeNic) {
                        $macBytes = $activeNic.GetPhysicalAddress().GetAddressBytes()
                        if ($macBytes.Length -eq 6) { $mac = ($macBytes | ForEach-Object { $_.ToString("X2") }) -join "-" }
                        $uni = $activeNic.GetIPProperties().UnicastAddresses | Where-Object { $_.Address.AddressFamily -eq 'InterNetwork' } | Select-Object -First 1
                        if ($uni) { $ip = $uni.Address.ToString() }
                    }

                    $payload = @{
                        labRoom            = $LabRoom
                        seatCode           = $SeatCode
                        vlanId             = $VlanId
                        hostname           = $env:COMPUTERNAME
                        ipAddress          = $ip
                        macAddress         = $mac
                        osUser             = $env:USERNAME
                        systemProxyEnabled = $proxyEnabled
                        systemProxyServer  = $proxyServer
                        removableUsbCount  = $usbCount
                        usbSummary         = $usbSummary
                        usbRndisDetected   = $hasRndis
                        forbiddenProcesses = @()
                    } | ConvertTo-Json -Compress

                    $headers = @{ "X-Agent-Key" = $ApiKey }
                    Invoke-RestMethod -Uri "$ServerUrl/api/agent/heartbeat" -Method Post -Headers $headers -Body ([System.Text.Encoding]::UTF8.GetBytes($payload)) -ContentType "application/json; charset=utf-8" -TimeoutSec 4 | Out-Null
                }
                catch {
                    Write-Warning "Chưa gửi được heartbeat về SOC: $($_.Exception.Message)"
                }

                Start-Sleep -Seconds $IntervalSec
            }
            """;
    }

    private async Task NotifyAndSyncViolationAsync(LabWorkstationState ws, LabAgentSettings cfg, CancellationToken ct)
    {
        var now = DateTime.UtcNow;
        var shouldSendTg = cfg.NotifyTelegram;
        if (_cooldown.TryGetValue(ws.WorkstationId, out var prev) && prev.Reason == ws.ViolationReason)
        {
            shouldSendTg = shouldSendTg && (now - prev.SentUtc).TotalSeconds >= 60;
        }

        if (shouldSendTg)
        {
            _cooldown[ws.WorkstationId] = (ws.ViolationReason, now);
            _ = await _telegramService.NotifySecurityModuleAlertAsync(
                category: $"VI PHẠM PHÒNG THI ({ws.LabRoom})",
                severity: "Critical",
                targetName: $"{ws.SeatCode} • {ws.Hostname} ({ws.IpAddress})",
                title: "Cảnh báo từ LabAgent máy thí sinh!",
                details: ws.ViolationReason,
                ct: ct);
        }

        if (cfg.SyncAlertsToIncidents)
        {
            try
            {
                using var scope = _scopeFactory.CreateScope();
                var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
                var hostNode = await db.NetworkNodes.FirstOrDefaultAsync(n => n.HostAddress == ws.IpAddress, ct)
                               ?? await db.NetworkNodes.FirstOrDefaultAsync(n => n.HostAddress == "127.0.0.1", ct)
                               ?? await db.NetworkNodes.FirstOrDefaultAsync(ct);
                if (hostNode == null) return;

                var alertTitle = $"[LabAgent] Vi phạm tại {ws.LabRoom} — {ws.SeatCode} ({ws.IpAddress})";
                var existing = await db.IncidentAlerts
                    .FirstOrDefaultAsync(a => !a.IsResolved && a.Title == alertTitle, ct);
                if (existing != null)
                {
                    existing.RootCauseHint = ws.ViolationReason;
                    existing.OccurrenceCount++;
                    existing.LastSeenAt = now;
                }
                else
                {
                    db.IncidentAlerts.Add(new IncidentAlert
                    {
                        NodeId = hostNode.Id,
                        Title = alertTitle,
                        Severity = AlertSeverity.Critical,
                        RootCauseHint = ws.ViolationReason,
                        SuggestedAction = $"Giám thị kiểm tra ngay vị trí {ws.SeatCode} tại {ws.LabRoom} (IP {ws.IpAddress}, User: {ws.OsUser}) trên màn hình /LabAgents.",
                        IsResolved = false,
                        OccurrenceCount = 1,
                        CreatedAt = now,
                        LastSeenAt = now
                    });
                }

                await db.SaveChangesAsync(ct);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Không thể đồng bộ cảnh báo LabAgent sang IncidentAlerts.");
            }
        }
    }

    private async Task ResolveAllLabAgentIncidentsAsync(CancellationToken ct)
    {
        try
        {
            using var scope = _scopeFactory.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
            var open = await db.IncidentAlerts
                .Where(a => !a.IsResolved && a.Title.StartsWith("[LabAgent]"))
                .ToListAsync(ct);
            if (open.Count == 0) return;

            var now = DateTime.UtcNow;
            foreach (var item in open)
            {
                item.IsResolved = true;
                item.ResolvedAt = now;
            }
            await db.SaveChangesAsync(ct);
        }
        catch { }
    }

    private LabAgentPersistentState LoadStateInternal()
    {
        if (_cachedState != null) return _cachedState;
        if (!File.Exists(_statePath))
        {
            _cachedState = new LabAgentPersistentState();
            return _cachedState;
        }

        try
        {
            var json = File.ReadAllText(_statePath, Encoding.UTF8);
            _cachedState = JsonSerializer.Deserialize<LabAgentPersistentState>(json) ?? new LabAgentPersistentState();
            return _cachedState;
        }
        catch
        {
            _cachedState = new LabAgentPersistentState();
            return _cachedState;
        }
    }

    private void SaveStateInternal(LabAgentPersistentState state)
    {
        _cachedState = state;
        File.WriteAllText(_statePath, JsonSerializer.Serialize(state, JsonOptions), Encoding.UTF8);
    }

    private static LabAgentSettings CloneSettings(LabAgentSettings s) => new()
    {
        SharedApiKey = s.SharedApiKey,
        ExamStrictMode = s.ExamStrictMode,
        LinkWithProxyExamMode = s.LinkWithProxyExamMode,
        ForbidUsbInExamMode = s.ForbidUsbInExamMode,
        RequireProxyInExamMode = s.RequireProxyInExamMode,
        ExpectedProxyPort = s.ExpectedProxyPort,
        HeartbeatTimeoutSeconds = s.HeartbeatTimeoutSeconds,
        NotifyTelegram = s.NotifyTelegram,
        SyncAlertsToIncidents = s.SyncAlertsToIncidents
    };
}
