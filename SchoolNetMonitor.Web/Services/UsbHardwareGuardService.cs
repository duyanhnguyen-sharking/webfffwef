using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using Microsoft.EntityFrameworkCore;
using SchoolNetMonitor.Web.Data;
using SchoolNetMonitor.Web.Models;

namespace SchoolNetMonitor.Web.Services;

/// <summary>
/// Cảm biến Giám sát Cắm USB & Phần cứng Vật lý — Chế độ CHỈ ĐỌC (100% Read-Only, 0% rủi ro hệ thống):
/// - Không can thiệp Registry, không khóa/ngắt thiết bị, không yêu cầu quyền Administrator.
/// - Kết hợp đọc ổ lưu trữ rời (DriveInfo), card mạng USB/4G RNDIS (NetworkInterface) và cây thiết bị USB PnP (pnputil XML).
/// - Tự gộp các giao diện con MI_xx của cùng 1 thiết bị vật lý, phân biệt 2 USB cùng hãng nhờ Serial phần cứng.
/// </summary>
public class UsbHardwareGuardService
{
    private const int MaxStoredEvents = 120;
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };
    private static readonly Regex VidPidRegex = new(@"VID_([0-9A-Fa-f]{4})&PID_([0-9A-Fa-f]{4})", RegexOptions.Compiled);
    private static readonly Regex MiInterfaceRegex = new(@"&MI_[0-9A-Fa-f]{2}", RegexOptions.Compiled | RegexOptions.IgnoreCase);

    private static readonly Dictionary<string, string> UsbVendorMap = new(StringComparer.OrdinalIgnoreCase)
    {
        ["0951"] = "Kingston",
        ["0781"] = "SanDisk",
        ["8564"] = "Transcend",
        ["125F"] = "ADATA",
        ["0930"] = "Toshiba / Kioxia",
        ["05DC"] = "Lexar",
        ["13FE"] = "Phison USB Flash",
        ["090C"] = "Silicon Motion USB",
        ["058F"] = "Alcor Micro USB",
        ["1F75"] = "Innostor USB",
        ["0BC2"] = "Seagate",
        ["1058"] = "Western Digital (WD)",
        ["04E8"] = "Samsung",
        ["05AC"] = "Apple",
        ["18D1"] = "Google / Android",
        ["2717"] = "Xiaomi",
        ["22D9"] = "OPPO",
        ["2D95"] = "vivo",
        ["12D1"] = "Huawei",
        ["2A70"] = "OnePlus",
        ["0FCE"] = "Sony Mobile",
        ["046D"] = "Logitech",
        ["1532"] = "Razer",
        ["0B05"] = "ASUS",
        ["1B1C"] = "Corsair",
        ["1038"] = "SteelSeries",
        ["258A"] = "SinoWealth Gaming HID",
        ["045E"] = "Microsoft",
        ["0BDA"] = "Realtek",
        ["0B95"] = "ASIX USB-Ethernet",
        ["2357"] = "TP-Link",
        ["148F"] = "Ralink / MediaTek Wi-Fi",
        ["0CF3"] = "Qualcomm Atheros",
        ["8087"] = "Intel",
        ["322E"] = "Sonix Webcam",
        ["0C45"] = "Microdia Webcam",
        ["1A86"] = "QinHeng (CH340 IoT/Serial)",
        ["10C4"] = "Silicon Labs (CP210x IoT)",
        ["0403"] = "FTDI Serial",
        ["2341"] = "Arduino",
        ["303A"] = "Espressif (ESP32)",
        ["2E8A"] = "Raspberry Pi Pico"
    };

    private readonly string _settingsPath;
    private readonly string _statePath;
    private readonly SchoolNetProxyService _proxyService;
    private readonly TelegramAlertService _telegramService;
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly ILogger<UsbHardwareGuardService> _logger;

    private readonly object _fileLock = new();
    private readonly SemaphoreSlim _scanLock = new(1, 1);
    private readonly ConcurrentDictionary<string, (string Signature, DateTime SentUtc)> _alertCooldown = new(StringComparer.OrdinalIgnoreCase);

    private UsbHardwareGuardSettings? _cachedSettings;
    private UsbHardwareGuardState? _cachedState;
    private string _lastSavedStateSignature = string.Empty;
    private HashSet<string> _previousConnectedKeys = new(StringComparer.OrdinalIgnoreCase);
    private Dictionary<string, UsbDetectedDevice> _previousDeviceLookup = new(StringComparer.OrdinalIgnoreCase);
    private bool _initializedSnapshot;
    private string _lastFastDriveSignature = string.Empty;
    private DateTime _lastFullPnpScanUtc = DateTime.MinValue;

    public event Action? OnStateChanged;

    public UsbHardwareGuardService(
        IWebHostEnvironment env,
        SchoolNetProxyService proxyService,
        TelegramAlertService telegramService,
        IServiceScopeFactory scopeFactory,
        ILogger<UsbHardwareGuardService> logger)
    {
        var dataDir = Path.Combine(env.ContentRootPath, "App_Data");
        Directory.CreateDirectory(dataDir);

        _settingsPath = Path.Combine(dataDir, "usb-hardware-guard-settings.json");
        _statePath = Path.Combine(dataDir, "usb-hardware-guard-state.json");
        _proxyService = proxyService;
        _telegramService = telegramService;
        _scopeFactory = scopeFactory;
        _logger = logger;
    }

    public UsbHardwareGuardSettings GetSettings()
    {
        lock (_fileLock)
        {
            if (_cachedSettings != null)
            {
                return CloneSettings(_cachedSettings);
            }

            if (!File.Exists(_settingsPath))
            {
                var defaults = new UsbHardwareGuardSettings();
                SaveSettingsInternal(defaults);
                _cachedSettings = defaults;
                return CloneSettings(defaults);
            }

            try
            {
                var json = File.ReadAllText(_settingsPath);
                _cachedSettings = NormalizeSettings(JsonSerializer.Deserialize<UsbHardwareGuardSettings>(json) ?? new UsbHardwareGuardSettings());
                return CloneSettings(_cachedSettings);
            }
            catch
            {
                _cachedSettings = new UsbHardwareGuardSettings();
                return CloneSettings(_cachedSettings);
            }
        }
    }

    public UsbHardwareGuardState GetState()
    {
        lock (_fileLock)
        {
            if (_cachedState != null)
            {
                return _cachedState;
            }

            if (!File.Exists(_statePath))
            {
                _cachedState = new UsbHardwareGuardState();
                return _cachedState;
            }

            try
            {
                var json = File.ReadAllText(_statePath);
                _cachedState = JsonSerializer.Deserialize<UsbHardwareGuardState>(json) ?? new UsbHardwareGuardState();
                return _cachedState;
            }
            catch
            {
                _cachedState = new UsbHardwareGuardState();
                return _cachedState;
            }
        }
    }

    public bool IsExamStrictActive(UsbHardwareGuardSettings? settings = null)
    {
        var cfg = settings ?? GetSettings();
        if (cfg.StrictExamUsbAlertMode)
        {
            return true;
        }

        if (cfg.LinkWithProxyExamMode)
        {
            return _proxyService.GetSettings().ExamModeEnabled;
        }

        return false;
    }

    public void UpdateGeneralSettings(
        bool enabled,
        int pollIntervalSeconds,
        bool hideSystemHubsAndInternal,
        bool strictExamUsbAlertMode,
        bool linkWithProxyExamMode,
        bool notifyTelegram,
        bool syncAlertsToIncidents,
        int alertCooldownMinutes)
    {
        var cfg = GetSettings();
        cfg.Enabled = enabled;
        cfg.PollIntervalSeconds = Math.Clamp(pollIntervalSeconds, 5, 120);
        cfg.HideSystemHubsAndInternal = hideSystemHubsAndInternal;
        cfg.StrictExamUsbAlertMode = strictExamUsbAlertMode;
        cfg.LinkWithProxyExamMode = linkWithProxyExamMode;
        cfg.NotifyTelegram = notifyTelegram;
        cfg.SyncAlertsToIncidents = syncAlertsToIncidents;
        cfg.AlertCooldownMinutes = Math.Clamp(alertCooldownMinutes, 1, 1440);
        SaveSettings(cfg);
        _alertCooldown.Clear();
        ReevaluateCachedState(cfg);
    }

    public void SetStrictExamUsbMode(bool enabled)
    {
        var cfg = GetSettings();
        cfg.StrictExamUsbAlertMode = enabled;
        SaveSettings(cfg);
        _alertCooldown.Clear();
        ReevaluateCachedState(cfg);
    }

    /// <summary>
    /// Kiểm tra siêu nhẹ (0.2 ms) xem ổ đĩa rời hoặc card mạng USB có biến động tức thời không,
    /// kết hợp chu kỳ đọc PnP XML để vừa phát hiện USB trong 1–2 giây vừa giữ CPU ~ 0%.
    /// </summary>
    public bool ShouldRunBackgroundScan()
    {
        var cfg = GetSettings();
        if (!cfg.Enabled)
        {
            return false;
        }

        var fastSig = ComputeFastStorageAndNicSignature();
        if (!string.Equals(fastSig, _lastFastDriveSignature, StringComparison.Ordinal))
        {
            return true;
        }

        return (DateTime.UtcNow - _lastFullPnpScanUtc).TotalSeconds >= cfg.PollIntervalSeconds;
    }

    public async Task<UsbGuardCheckResult> RunScanAsync(string triggerSource = "Tự động", CancellationToken ct = default)
    {
        await _scanLock.WaitAsync(ct);
        try
        {
            var sw = Stopwatch.StartNew();
            var cfg = GetSettings();
            var state = GetState();
            var nowUtc = DateTime.UtcNow;
            var nowVn = VietnamTimeHelper.Format(nowUtc);

            _lastFastDriveSignature = ComputeFastStorageAndNicSignature();
            _lastFullPnpScanUtc = nowUtc;

            var rawDevices = await DiscoverConnectedUsbDevicesReadOnlyAsync(nowVn, ct);
            var examActive = IsExamStrictActive(cfg);
            var result = AnalyzeUsbDevices(rawDevices, cfg, examActive, nowVn, sw.ElapsedMilliseconds);

            // Detect newly plugged & unplugged devices for real-time event timeline
            var currentVisible = result.CurrentDevices;
            var currentMap = currentVisible
                .GroupBy(d => d.DeviceKey, StringComparer.OrdinalIgnoreCase)
                .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

            if (_initializedSnapshot)
            {
                foreach (var kv in currentMap)
                {
                    if (!_previousConnectedKeys.Contains(kv.Key))
                    {
                        var dev = kv.Value;
                        var finding = result.Findings.FirstOrDefault(f => string.Equals(f.DeviceKey, dev.DeviceKey, StringComparison.OrdinalIgnoreCase));
                        var sev = finding?.Severity ?? "Info";
                        var driveSuffix = string.IsNullOrWhiteSpace(dev.DriveInfoText) ? string.Empty : $" • {dev.DriveInfoText}";
                        PrependEvent(state, new UsbGuardEventItem
                        {
                            TimestampVn = nowVn,
                            EventType = finding != null ? "Cắm thiết bị lạ / Vi phạm" : "Cắm thiết bị tin cậy",
                            Severity = sev,
                            DeviceName = dev.Name,
                            VidPid = dev.VidPid,
                            Details = $"Phát hiện cắm mới [{dev.CategoryLabel}] hãng {dev.VendorName} (VID:PID {dev.VidPid}, Serial: {dev.SerialNumber}){driveSuffix}."
                        });
                    }
                }

                foreach (var oldKey in _previousConnectedKeys)
                {
                    if (!currentMap.ContainsKey(oldKey) && _previousDeviceLookup.TryGetValue(oldKey, out var removed))
                    {
                        PrependEvent(state, new UsbGuardEventItem
                        {
                            TimestampVn = nowVn,
                            EventType = "Rút thiết bị",
                            Severity = "Info",
                            DeviceName = removed.Name,
                            VidPid = removed.VidPid,
                            Details = $"Thiết bị [{removed.CategoryLabel}] ({removed.VendorName} • {removed.VidPid}) đã được rút khỏi máy."
                        });
                    }
                }
            }

            _previousConnectedKeys = currentMap.Keys.ToHashSet(StringComparer.OrdinalIgnoreCase);
            _previousDeviceLookup = currentMap;
            _initializedSnapshot = true;

            await NotifyAndSyncFindingsAsync(result, state.LastResult, cfg, state, ct);

            sw.Stop();
            result.ScanDurationMs = sw.ElapsedMilliseconds;
            state.LastCheckedAtUtc = nowUtc;
            state.LastCheckedAtVn = nowVn;
            state.TotalScansCount++;
            state.LastResult = result;

            var stateSig = $"{result.Status}|{result.ExamStrictActive}|{string.Join(",", result.CurrentDevices.Select(d => d.DeviceKey))}|{result.Findings.Count}|{state.Events.Count}";
            var isManual = triggerSource.Contains("Thủ công", StringComparison.OrdinalIgnoreCase)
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

    public async Task<(bool Success, string Message)> CaptureCurrentAsTrustedBaselineAsync(CancellationToken ct = default)
    {
        var nowVn = VietnamTimeHelper.Format(DateTime.UtcNow);
        var cfg = GetSettings();
        var devices = await DiscoverConnectedUsbDevicesReadOnlyAsync(nowVn, ct);
        var eligible = devices
            .Where(d => !cfg.HideSystemHubsAndInternal || !d.IsInternalHubOrController)
            .ToList();

        var trusted = eligible
            .GroupBy(d => d.DeviceKey, StringComparer.OrdinalIgnoreCase)
            .Select(g =>
            {
                var d = g.First();
                return new UsbTrustedDeviceItem
                {
                    DeviceKey = d.DeviceKey,
                    VidPid = d.VidPid,
                    SerialNumber = d.SerialNumber,
                    Name = d.Name,
                    CategoryCode = d.CategoryCode,
                    CategoryLabel = d.CategoryLabel,
                    VendorName = d.VendorName,
                    ApprovedAtVn = nowVn
                };
            })
            .ToList();

        cfg.TrustedDevices = trusted;
        SaveSettings(cfg);
        _alertCooldown.Clear();

        var state = GetState();
        state.LastResult = AnalyzeUsbDevices(devices, cfg, IsExamStrictActive(cfg), nowVn, 0);
        PrependEvent(state, new UsbGuardEventItem
        {
            TimestampVn = nowVn,
            EventType = "Chốt Kho Phần cứng",
            Severity = "Info",
            DeviceName = "Máy chủ Giám sát",
            VidPid = "-",
            Details = $"Đã lưu {trusted.Count} thiết bị ngoại vi đang cắm sẵn làm Kho Phần cứng Tin cậy."
        });
        SaveState(state);
        OnStateChanged?.Invoke();

        return (true, $"Đã chốt {trusted.Count} thiết bị đang cắm làm Kho Phần cứng Tin cậy.");
    }

    public (bool Success, string Message) ApproveDevice(UsbDetectedDevice dev)
    {
        if (string.IsNullOrWhiteSpace(dev.DeviceKey))
        {
            return (false, "Không xác định được mã định danh thiết bị.");
        }

        var cfg = GetSettings();
        cfg.TrustedDevices.RemoveAll(t => string.Equals(t.DeviceKey, dev.DeviceKey, StringComparison.OrdinalIgnoreCase));
        cfg.BannedDevices.RemoveAll(b => string.Equals(b.DeviceKey, dev.DeviceKey, StringComparison.OrdinalIgnoreCase));
        cfg.TrustedDevices.Add(new UsbTrustedDeviceItem
        {
            DeviceKey = dev.DeviceKey,
            VidPid = dev.VidPid,
            SerialNumber = dev.SerialNumber,
            Name = dev.Name,
            CategoryCode = dev.CategoryCode,
            CategoryLabel = dev.CategoryLabel,
            VendorName = dev.VendorName,
            ApprovedAtVn = VietnamTimeHelper.Format(DateTime.UtcNow)
        });

        SaveSettings(cfg);
        _alertCooldown.Clear();
        ReevaluateCachedState(cfg);
        return (true, $"Đã thêm '{dev.Name}' ({dev.VidPid}) vào Kho Phần cứng Tin cậy.");
    }

    public (bool Success, string Message) ApproveFinding(UsbFindingItem finding)
    {
        return ApproveDevice(new UsbDetectedDevice
        {
            DeviceKey = finding.DeviceKey,
            InstanceId = finding.InstanceId,
            VidPid = finding.VidPid,
            SerialNumber = finding.SerialNumber,
            Name = finding.Name,
            CategoryCode = finding.CategoryCode,
            CategoryLabel = finding.CategoryLabel,
            VendorName = finding.VendorName
        });
    }

    public void RemoveTrustedDevice(string deviceKey)
    {
        var cfg = GetSettings();
        cfg.TrustedDevices.RemoveAll(t => string.Equals(t.DeviceKey, deviceKey, StringComparison.OrdinalIgnoreCase));
        SaveSettings(cfg);
        _alertCooldown.Clear();
        ReevaluateCachedState(cfg);
    }

    public (bool Success, string Message) BanDevice(string deviceKey, string vidPid, string name, string reason)
    {
        if (string.IsNullOrWhiteSpace(deviceKey))
        {
            return (false, "Mã thiết bị không hợp lệ.");
        }

        var cfg = GetSettings();
        cfg.TrustedDevices.RemoveAll(t => string.Equals(t.DeviceKey, deviceKey, StringComparison.OrdinalIgnoreCase));
        cfg.BannedDevices.RemoveAll(b => string.Equals(b.DeviceKey, deviceKey, StringComparison.OrdinalIgnoreCase));
        cfg.BannedDevices.Add(new UsbBannedDeviceItem
        {
            DeviceKey = deviceKey,
            VidPid = string.IsNullOrWhiteSpace(vidPid) ? "-" : vidPid,
            Name = string.IsNullOrWhiteSpace(name) ? "Thiết bị USB bị cấm" : name,
            Reason = string.IsNullOrWhiteSpace(reason) ? "Cấm sử dụng trên máy giám sát / phòng thi" : reason.Trim(),
            BannedAtVn = VietnamTimeHelper.Format(DateTime.UtcNow)
        });

        SaveSettings(cfg);
        _alertCooldown.Clear();
        ReevaluateCachedState(cfg);
        return (true, $"Đã đưa '{name}' vào Danh sách Cấm USB. Mọi lần cắm sẽ báo động Critical ngay.");
    }

    public void UnbanDevice(string deviceKey)
    {
        var cfg = GetSettings();
        cfg.BannedDevices.RemoveAll(b => string.Equals(b.DeviceKey, deviceKey, StringComparison.OrdinalIgnoreCase));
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

    public static string ResolveUsbVendor(string? vidHex, string? rawManufacturer)
    {
        if (!string.IsNullOrWhiteSpace(vidHex) && UsbVendorMap.TryGetValue(vidHex.Trim(), out var mapped))
        {
            return mapped;
        }

        if (!string.IsNullOrWhiteSpace(rawManufacturer)
            && !rawManufacturer.StartsWith("(", StringComparison.Ordinal)
            && !rawManufacturer.Contains("Standard", StringComparison.OrdinalIgnoreCase)
            && !rawManufacturer.Contains("Compatible", StringComparison.OrdinalIgnoreCase)
            && !string.Equals(rawManufacturer.Trim(), "Microsoft", StringComparison.OrdinalIgnoreCase))
        {
            return rawManufacturer.Trim();
        }

        return !string.IsNullOrWhiteSpace(vidHex) ? $"VID {vidHex.ToUpperInvariant()}" : "Không rõ";
    }

    /// <summary>
    /// Phân tích XML chỉ đọc từ `pnputil /enum-devices /connected /bus USB /format xml` (và USBSTOR),
    /// tự gộp các giao diện con `&MI_xx` về đúng 1 thiết bị vật lý và trích xuất Serial cứng nếu có.
    /// </summary>
    public static List<UsbDetectedDevice> ParsePnpXml(
        string? usbXml,
        string? usbStorXml,
        List<(string DriveRoot, string Label, string Format, double TotalGb, double FreeGb)> removableDrives,
        List<(string Name, string Description)> usbNetworkNics,
        string nowVn)
    {
        var rawNodes = new List<(string InstanceId, string Description, string ClassName, string Manufacturer, string DriverName)>();
        ExtractXmlDevices(usbXml, rawNodes);

        var storModels = new List<string>();
        var storNodes = new List<(string InstanceId, string Description, string ClassName, string Manufacturer, string DriverName)>();
        ExtractXmlDevices(usbStorXml, storNodes);
        foreach (var sn in storNodes)
        {
            if (!string.IsNullOrWhiteSpace(sn.Description))
            {
                storModels.Add(sn.Description.Trim());
            }
        }

        // Separate parent USB physical nodes from &MI_xx composite child interfaces
        var parentByVidPid = new Dictionary<string, List<UsbDetectedDevice>>(StringComparer.OrdinalIgnoreCase);
        var childInterfaces = new List<(string VidPid, string InstanceId, string Description, string ClassName, string Manufacturer, string DriverName)>();
        var result = new List<UsbDetectedDevice>();

        foreach (var node in rawNodes)
        {
            if (string.IsNullOrWhiteSpace(node.InstanceId)) continue;

            var isRootOrHub = node.InstanceId.Contains("ROOT_HUB", StringComparison.OrdinalIgnoreCase)
                              || node.Description.Contains("Root Hub", StringComparison.OrdinalIgnoreCase)
                              || node.Description.Contains("Generic USB Hub", StringComparison.OrdinalIgnoreCase)
                              || node.DriverName.Contains("usbhub", StringComparison.OrdinalIgnoreCase);

            var m = VidPidRegex.Match(node.InstanceId);
            var vid = m.Success ? m.Groups[1].Value.ToUpperInvariant() : string.Empty;
            var pid = m.Success ? m.Groups[2].Value.ToUpperInvariant() : string.Empty;
            var vidPid = m.Success ? $"{vid}:{pid}" : "-";

            if (MiInterfaceRegex.IsMatch(node.InstanceId) && vidPid != "-")
            {
                childInterfaces.Add((vidPid, node.InstanceId, node.Description, node.ClassName, node.Manufacturer, node.DriverName));
                continue;
            }

            var serial = ExtractHardwareSerial(node.InstanceId);
            var deviceKey = BuildDeviceKey(node.InstanceId, vidPid, serial);
            var vendor = ResolveUsbVendor(vid, node.Manufacturer);
            var (catCode, catLabel, isStor, isNet, isInternal) = ClassifyUsbDevice(
                node.InstanceId, node.Description, node.ClassName, node.DriverName, vid, isRootOrHub);

            var dev = new UsbDetectedDevice
            {
                DeviceKey = deviceKey,
                InstanceId = node.InstanceId,
                Name = FriendlyDeviceName(node.Description, node.ClassName, vendor, vidPid),
                ClassName = node.ClassName,
                CategoryCode = catCode,
                CategoryLabel = catLabel,
                VendorName = vendor,
                VidPid = vidPid,
                SerialNumber = serial,
                IsRemovableStorage = isStor,
                IsUsbNetworkAdapter = isNet,
                IsInternalHubOrController = isInternal,
                DetectedAtVn = nowVn
            };

            result.Add(dev);
            if (vidPid != "-")
            {
                if (!parentByVidPid.TryGetValue(vidPid, out var list))
                {
                    list = new List<UsbDetectedDevice>();
                    parentByVidPid[vidPid] = list;
                }
                list.Add(dev);
            }
        }

        // Enrich parent composite devices using their MI_xx child interfaces (e.g. Camera, Mass Storage, MTP, RNDIS, HID)
        foreach (var grp in childInterfaces.GroupBy(c => c.VidPid, StringComparer.OrdinalIgnoreCase))
        {
            var bestChild = grp
                .OrderByDescending(c => ScoreChildInterfaceSpecificity(c.Description, c.ClassName, c.DriverName))
                .First();

            var m = VidPidRegex.Match(bestChild.InstanceId);
            var vid = m.Success ? m.Groups[1].Value.ToUpperInvariant() : string.Empty;
            var (childCatCode, childCatLabel, childStor, childNet, childInternal) = ClassifyUsbDevice(
                bestChild.InstanceId, bestChild.Description, bestChild.ClassName, bestChild.DriverName, vid, false);

            if (parentByVidPid.TryGetValue(grp.Key, out var parents) && parents.Count > 0)
            {
                foreach (var p in parents)
                {
                    if (p.Name.Contains("Composite Device", StringComparison.OrdinalIgnoreCase)
                        || p.CategoryCode == "USB_OTHER")
                    {
                        var vendor = p.VendorName;
                        p.ClassName = string.IsNullOrWhiteSpace(bestChild.ClassName) ? p.ClassName : bestChild.ClassName;
                        p.CategoryCode = childCatCode;
                        p.CategoryLabel = childCatLabel;
                        p.Name = FriendlyDeviceName(bestChild.Description, bestChild.ClassName, vendor, p.VidPid);
                    }
                    p.IsRemovableStorage |= childStor;
                    p.IsUsbNetworkAdapter |= childNet;
                    if (childInternal) p.IsInternalHubOrController = true;
                }
            }
            else
            {
                var vendor = ResolveUsbVendor(vid, bestChild.Manufacturer);
                result.Add(new UsbDetectedDevice
                {
                    DeviceKey = $"VIDPID:{grp.Key}",
                    InstanceId = bestChild.InstanceId,
                    Name = FriendlyDeviceName(bestChild.Description, bestChild.ClassName, vendor, grp.Key),
                    ClassName = bestChild.ClassName,
                    CategoryCode = childCatCode,
                    CategoryLabel = childCatLabel,
                    VendorName = vendor,
                    VidPid = grp.Key,
                    SerialNumber = "-",
                    IsRemovableStorage = childStor,
                    IsUsbNetworkAdapter = childNet,
                    IsInternalHubOrController = childInternal,
                    DetectedAtVn = nowVn
                });
            }
        }

        // Attach USBSTOR friendly disk model & mounted removable drive letters (E:\, F:\...)
        var storageDevices = result.Where(d => d.IsRemovableStorage || d.CategoryCode == "USB_STORAGE").ToList();
        for (var i = 0; i < storModels.Count && i < storageDevices.Count; i++)
        {
            if (storageDevices[i].Name.Contains("Mass Storage", StringComparison.OrdinalIgnoreCase)
                || storageDevices[i].Name.Contains("USB Storage", StringComparison.OrdinalIgnoreCase)
                || storageDevices[i].Name.Contains("Composite", StringComparison.OrdinalIgnoreCase))
            {
                storageDevices[i].Name = storModels[i];
            }
        }

        if (removableDrives.Count > 0)
        {
            var formattedDrives = removableDrives
                .Select(d => $"Ổ {d.DriveRoot} ({(string.IsNullOrWhiteSpace(d.Label) ? "USB" : d.Label)} • {d.TotalGb:0.0} GB, {d.Format})")
                .ToList();

            if (storageDevices.Count > 0)
            {
                for (var i = 0; i < removableDrives.Count; i++)
                {
                    var target = storageDevices[Math.Min(i, storageDevices.Count - 1)];
                    target.DriveInfoText = string.IsNullOrWhiteSpace(target.DriveInfoText)
                        ? formattedDrives[i]
                        : $"{target.DriveInfoText}; {formattedDrives[i]}";
                    target.IsRemovableStorage = true;
                    target.CategoryCode = "USB_STORAGE";
                    target.CategoryLabel = "USB Lưu trữ / Ổ cứng rời";
                }
            }
            else
            {
                // Fallback guarantee: even if PnP hasn't listed USBSTOR yet, DriveInfo immediately exposes removable USB drives!
                foreach (var d in removableDrives)
                {
                    var driveKey = $"DRIVE:{d.DriveRoot.TrimEnd('\\', '/')}";
                    var label = string.IsNullOrWhiteSpace(d.Label) ? "USB Lưu trữ Rời" : $"USB {d.Label}";
                    result.Add(new UsbDetectedDevice
                    {
                        DeviceKey = driveKey,
                        InstanceId = driveKey,
                        Name = $"{label} ({d.DriveRoot})",
                        ClassName = "DiskDrive",
                        CategoryCode = "USB_STORAGE",
                        CategoryLabel = "USB Lưu trữ / Ổ cứng rời",
                        VendorName = "Ổ đĩa USB rời",
                        VidPid = "-",
                        SerialNumber = "-",
                        DriveInfoText = $"Ổ {d.DriveRoot} ({(string.IsNullOrWhiteSpace(d.Label) ? "USB" : d.Label)} • {d.TotalGb:0.0} GB, {d.Format})",
                        IsRemovableStorage = true,
                        DetectedAtVn = nowVn
                    });
                }
            }
        }

        // Fallback guarantee for active USB Network / 4G RNDIS Tethering adapters
        foreach (var nic in usbNetworkNics)
        {
            var alreadyHasUsbNet = result.Any(d => d.IsUsbNetworkAdapter);
            if (!alreadyHasUsbNet)
            {
                var nicKey = $"USBNIC:{nic.Description.Trim().ToUpperInvariant()}";
                result.Add(new UsbDetectedDevice
                {
                    DeviceKey = nicKey,
                    InstanceId = nicKey,
                    Name = $"{nic.Description} ({nic.Name})",
                    ClassName = "Net",
                    CategoryCode = "USB_NETWORK",
                    CategoryLabel = "Card mạng USB / Chia mạng 4G (RNDIS)",
                    VendorName = "USB Network / Tethering",
                    VidPid = "-",
                    SerialNumber = "-",
                    IsUsbNetworkAdapter = true,
                    DetectedAtVn = nowVn
                });
            }
        }

        return result
            .OrderByDescending(d => d.IsRemovableStorage || d.IsUsbNetworkAdapter)
            .ThenBy(d => d.CategoryCode)
            .ThenBy(d => d.Name)
            .ToList();
    }

    /// <summary>
    /// Logic đối chiếu thuần (pure static) phục vụ cả chạy thật lẫn kiểm thử tự động:
    /// - Phát hiện USB nằm trong Danh sách Cấm (Blacklist -> Critical).
    /// - Trong Chế độ Phòng thi: cảnh báo Critical ngay khi có bất kỳ USB lưu trữ, Điện thoại MTP hoặc USB 4G RNDIS nào!
    /// - Đối chiếu Kho Phần cứng Tin cậy: cảnh báo thiết bị USB/HID/Ngoại vi mới cắm chưa được duyệt.
    /// </summary>
    public static UsbGuardCheckResult AnalyzeUsbDevices(
        List<UsbDetectedDevice> allDiscoveredDevices,
        UsbHardwareGuardSettings settings,
        bool examStrictActive,
        string nowVn,
        long scanDurationMs = 0)
    {
        var visibleDevices = allDiscoveredDevices
            .Where(d => !settings.HideSystemHubsAndInternal || !d.IsInternalHubOrController)
            .ToList();

        var trustedList = settings.TrustedDevices ?? new List<UsbTrustedDeviceItem>();

        var bannedByKey = (settings.BannedDevices ?? new List<UsbBannedDeviceItem>())
            .Where(b => !string.IsNullOrWhiteSpace(b.DeviceKey))
            .GroupBy(b => b.DeviceKey, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

        var findings = new List<UsbFindingItem>();
        var hasBaseline = trustedList.Count > 0;

        foreach (var dev in visibleDevices)
        {
            var isTrustedDev = IsDeviceTrusted(dev, trustedList);

            // 1) Blacklisted device -> Always Critical!
            if (bannedByKey.TryGetValue(dev.DeviceKey, out var banned))
            {
                findings.Add(CreateFinding(
                    dev,
                    "BANNED_USB",
                    "Critical",
                    $"Thiết bị nằm trong Danh sách Cấm xuất hiện ({banned.Reason})!"));
                continue;
            }

            // 2) USB Network / 4G Tethering (RNDIS / USB Wi-Fi / USB LAN) -> Bypass network risk!
            if (dev.IsUsbNetworkAdapter || dev.CategoryCode == "USB_NETWORK")
            {
                if (examStrictActive || !isTrustedDev)
                {
                    findings.Add(CreateFinding(
                        dev,
                        "USB_TETHERING_BYPASS",
                        "Critical",
                        examStrictActive
                            ? "[VI PHẠM PHÒNG THI] Phát hiện cắm Card mạng USB / Chia mạng 4G qua cáp điện thoại (RNDIS) để lách tường lửa!"
                            : "Phát hiện cắm Card mạng USB rời / Chia mạng 4G qua cáp USB (nguy cơ lách mạng nội bộ)!"));
                    continue;
                }
            }

            // 3) Strict Exam Mode: ANY USB Storage or Mobile Phone MTP cable is forbidden (even if trusted earlier)!
            if (examStrictActive && (dev.IsRemovableStorage || dev.CategoryCode is "USB_STORAGE" or "MOBILE_MTP"))
            {
                var detail = dev.CategoryCode == "MOBILE_MTP"
                    ? "[VI PHẠM PHÒNG THI] Phát hiện cắm cáp Điện thoại / Thiết bị di động (MTP) trong giờ thi!"
                    : $"[VI PHẠM PHÒNG THI] Phát hiện cắm USB Lưu trữ / Ổ cứng rời {(string.IsNullOrWhiteSpace(dev.DriveInfoText) ? string.Empty : $"({dev.DriveInfoText}) ")}trong giờ thi!";
                findings.Add(CreateFinding(dev, "EXAM_USB_VIOLATION", "Critical", detail));
                continue;
            }

            // 4) Compare against Trusted Hardware Baseline
            if (hasBaseline && !isTrustedDev)
            {
                var isHighRisk = examStrictActive
                                 || dev.IsRemovableStorage
                                 || dev.CategoryCode is "USB_STORAGE" or "MOBILE_MTP";
                var reason = dev.CategoryCode switch
                {
                    "USB_STORAGE" => $"Phát hiện cắm USB Lưu trữ lạ chưa có trong Kho Tin cậy {(string.IsNullOrWhiteSpace(dev.DriveInfoText) ? string.Empty : $"— {dev.DriveInfoText}")}",
                    "MOBILE_MTP" => "Phát hiện cắm Điện thoại / Thiết bị di động lạ qua cổng USB",
                    "USB_HID" => "Phát hiện cắm Thiết bị Nhập liệu USB mới (Bàn phím/Chuột rời hoặc nghi USB HID giả bàn phím)",
                    "USB_SERIAL_IOT" => "Phát hiện cắm Mạch nhúng / Cổng COM USB lạ (Arduino / ESP32 / Serial)",
                    _ => $"Phát hiện cắm Thiết bị phần cứng USB mới chưa được duyệt ({dev.VendorName})"
                };

                findings.Add(CreateFinding(
                    dev,
                    examStrictActive ? "EXAM_USB_VIOLATION" : "ROGUE_USB",
                    isHighRisk ? "Critical" : "Warning",
                    reason));
            }
            else if (!hasBaseline && (dev.IsRemovableStorage || dev.CategoryCode is "USB_STORAGE" or "MOBILE_MTP"))
            {
                // Even before baseline is captured, highlight active removable USB storage or phone cable right away!
                findings.Add(CreateFinding(
                    dev,
                    "ROGUE_USB",
                    "Warning",
                    $"Đang cắm {dev.CategoryLabel} {(string.IsNullOrWhiteSpace(dev.DriveInfoText) ? string.Empty : $"({dev.DriveInfoText})")} — chưa chốt Kho Phần cứng Tin cậy."));
            }
        }

        var hasCrit = findings.Any(f => f.Severity == "Critical");
        var hasWarn = findings.Any(f => f.Severity == "Warning");
        var status = hasCrit ? "Critical" : (hasWarn ? "Warning" : "OK");

        var storCount = visibleDevices.Count(d => d.IsRemovableStorage || d.CategoryCode == "USB_STORAGE");
        var netCount = visibleDevices.Count(d => d.IsUsbNetworkAdapter || d.CategoryCode == "USB_NETWORK");

        string summary;
        if (findings.Count == 0)
        {
            summary = hasBaseline
                ? $"An toàn: {visibleDevices.Count} thiết bị ngoại vi khớp Kho Tin cậy ({trustedList.Count} mẫu), 0 USB lạ."
                : $"Đang nhận diện {visibleDevices.Count} thiết bị ngoại vi (0 USB lưu trữ rời). Bấm 'Chốt Phần cứng Đang Cắm Làm Chuẩn' để bật canh gác.";
        }
        else
        {
            summary = examStrictActive
                ? $"BÁO ĐỘNG PHÒNG THI: Phát hiện {findings.Count} thiết bị USB / phần cứng vi phạm đang cắm vào máy!"
                : $"Cảnh báo Phần cứng: Phát hiện {findings.Count} thiết bị USB lạ / chưa được tin cậy!";
        }

        return new UsbGuardCheckResult
        {
            CheckedAtVn = nowVn,
            ScanDurationMs = scanDurationMs,
            Status = status,
            ExamStrictActive = examStrictActive,
            ConnectedCount = visibleDevices.Count,
            BaselineCount = trustedList.Count,
            RogueCount = findings.Count,
            RemovableStorageCount = storCount,
            UsbNetworkCount = netCount,
            Summary = summary,
            CurrentDevices = visibleDevices,
            Findings = findings
                .OrderByDescending(f => f.Severity == "Critical")
                .ThenBy(f => f.Name)
                .ToList()
        };
    }

    private static UsbFindingItem CreateFinding(UsbDetectedDevice dev, string alertCode, string severity, string reason) => new()
    {
        AlertCode = alertCode,
        Severity = severity,
        DeviceKey = dev.DeviceKey,
        InstanceId = dev.InstanceId,
        Name = dev.Name,
        CategoryCode = dev.CategoryCode,
        CategoryLabel = dev.CategoryLabel,
        VendorName = dev.VendorName,
        VidPid = dev.VidPid,
        SerialNumber = dev.SerialNumber,
        DriveInfoText = dev.DriveInfoText,
        Reason = reason.Trim()
    };

    private async Task<List<UsbDetectedDevice>> DiscoverConnectedUsbDevicesReadOnlyAsync(string nowVn, CancellationToken ct)
    {
        var removableDrives = ReadMountedRemovableDrivesReadOnly();
        var usbNetworkNics = ReadUsbNetworkAdaptersReadOnly();

        var usbXml = await RunPnpUtilXmlReadOnlyAsync("USB", ct);
        var needStorScan = removableDrives.Count > 0
                           || usbXml.Contains("Mass Storage", StringComparison.OrdinalIgnoreCase)
                           || usbXml.Contains("USBSTOR", StringComparison.OrdinalIgnoreCase);
        var storXml = needStorScan ? await RunPnpUtilXmlReadOnlyAsync("USBSTOR", ct) : string.Empty;

        return ParsePnpXml(usbXml, storXml, removableDrives, usbNetworkNics, nowVn);
    }

    private static string ComputeFastStorageAndNicSignature()
    {
        var sb = new StringBuilder();
        try
        {
            foreach (var d in DriveInfo.GetDrives().Where(x => x.DriveType == DriveType.Removable))
            {
                sb.Append(d.Name).Append(':').Append(d.IsReady ? '1' : '0').Append('|');
            }
        }
        catch { }

        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces()
                         .Where(n => n.OperationalStatus == OperationalStatus.Up && IsUsbNetworkDescription(n.Description, n.Name)))
            {
                sb.Append(nic.Id).Append('|');
            }
        }
        catch { }

        return sb.ToString();
    }

    private static List<(string DriveRoot, string Label, string Format, double TotalGb, double FreeGb)> ReadMountedRemovableDrivesReadOnly()
    {
        var list = new List<(string, string, string, double, double)>();
        try
        {
            foreach (var d in DriveInfo.GetDrives().Where(x => x.DriveType == DriveType.Removable))
            {
                if (d.IsReady)
                {
                    var totalGb = d.TotalSize / (1024.0 * 1024.0 * 1024.0);
                    var freeGb = d.AvailableFreeSpace / (1024.0 * 1024.0 * 1024.0);
                    list.Add((d.Name, d.VolumeLabel ?? string.Empty, d.DriveFormat ?? "FAT/NTFS", totalGb, freeGb));
                }
                else
                {
                    list.Add((d.Name, "USB/Đầu đọc thẻ", "Chưa nạp", 0, 0));
                }
            }
        }
        catch { }

        return list;
    }

    private static List<(string Name, string Description)> ReadUsbNetworkAdaptersReadOnly()
    {
        var list = new List<(string, string)>();
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up) continue;
                if (IsUsbNetworkDescription(nic.Description, nic.Name))
                {
                    list.Add((nic.Name, nic.Description));
                }
            }
        }
        catch { }

        return list;
    }

    private static bool IsUsbNetworkDescription(string? desc, string? name)
    {
        var d = $"{desc} {name}";
        return d.Contains("Remote NDIS", StringComparison.OrdinalIgnoreCase)
               || d.Contains("RNDIS", StringComparison.OrdinalIgnoreCase)
               || d.Contains("USB Ethernet", StringComparison.OrdinalIgnoreCase)
               || d.Contains("USB LAN", StringComparison.OrdinalIgnoreCase)
               || d.Contains("USB FE", StringComparison.OrdinalIgnoreCase)
               || d.Contains("USB GbE", StringComparison.OrdinalIgnoreCase)
               || d.Contains("USB Wireless", StringComparison.OrdinalIgnoreCase)
               || d.Contains("USB Wi-Fi", StringComparison.OrdinalIgnoreCase)
               || d.Contains("Mobile Broadband", StringComparison.OrdinalIgnoreCase)
               || d.Contains("ASIX", StringComparison.OrdinalIgnoreCase);
    }

    private static async Task<string> RunPnpUtilXmlReadOnlyAsync(string busName, CancellationToken ct)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "pnputil.exe",
                Arguments = $"/enum-devices /connected /bus {busName} /format xml",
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

    private static void ExtractXmlDevices(
        string? xml,
        List<(string InstanceId, string Description, string ClassName, string Manufacturer, string DriverName)> target)
    {
        if (string.IsNullOrWhiteSpace(xml)) return;
        var idx = xml.IndexOf("<PnpUtil", StringComparison.OrdinalIgnoreCase);
        if (idx < 0) return;

        var cleanXml = xml[idx..].Trim();
        if (!cleanXml.Contains("<Device", StringComparison.OrdinalIgnoreCase)) return;

        try
        {
            var doc = XDocument.Parse(cleanXml);
            foreach (var el in doc.Descendants("Device"))
            {
                var instanceId = (string?)el.Attribute("InstanceId") ?? string.Empty;
                var desc = (string?)el.Element("DeviceDescription") ?? string.Empty;
                var cls = (string?)el.Element("ClassName") ?? string.Empty;
                var mfg = (string?)el.Element("ManufacturerName") ?? string.Empty;
                var drv = (string?)el.Element("DriverName") ?? string.Empty;
                target.Add((instanceId.Trim(), desc.Trim(), cls.Trim(), mfg.Trim(), drv.Trim()));
            }
        }
        catch
        {
            // Ignore malformed PnP output gracefully.
        }
    }

    private static string ExtractHardwareSerial(string instanceId)
    {
        var parts = instanceId.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 3) return "-";

        var tail = parts[2].Trim();
        // In Windows USB PnP, an instance tail containing '&' (e.g. 5&274d72c6&0&2) is a port-generated ID, not a factory serial.
        if (string.IsNullOrWhiteSpace(tail) || tail.Contains('&'))
        {
            return "-";
        }

        return tail.ToUpperInvariant();
    }

    private static string BuildDeviceKey(string instanceId, string vidPid, string serial)
    {
        if (vidPid != "-" && serial != "-")
        {
            return $"{vidPid}#{serial}";
        }

        return instanceId.Trim().ToUpperInvariant();
    }

    private static (string Code, string Label, bool IsStorage, bool IsNet, bool IsInternal) ClassifyUsbDevice(
        string instanceId,
        string description,
        string className,
        string driverName,
        string vidHex,
        bool isRootOrHub)
    {
        if (isRootOrHub)
        {
            return ("USB_HUB", "Bộ chia USB Hệ thống (Root/Hub)", false, false, true);
        }

        if (className.Equals("Bluetooth", StringComparison.OrdinalIgnoreCase)
            || description.Contains("Bluetooth", StringComparison.OrdinalIgnoreCase)
            || vidHex.Equals("8087", StringComparison.OrdinalIgnoreCase))
        {
            return ("USB_INTERNAL_BT", "Module Bluetooth Tích hợp", false, false, true);
        }

        if (className.Equals("DiskDrive", StringComparison.OrdinalIgnoreCase)
            || driverName.Contains("usbstor", StringComparison.OrdinalIgnoreCase)
            || driverName.Contains("uaspstor", StringComparison.OrdinalIgnoreCase)
            || description.Contains("Mass Storage", StringComparison.OrdinalIgnoreCase)
            || description.Contains("USB Attached SCSI", StringComparison.OrdinalIgnoreCase))
        {
            return ("USB_STORAGE", "USB Lưu trữ / Ổ cứng rời", true, false, false);
        }

        if (className.Equals("WPD", StringComparison.OrdinalIgnoreCase)
            || description.Contains("MTP", StringComparison.OrdinalIgnoreCase)
            || description.Contains("Apple iPhone", StringComparison.OrdinalIgnoreCase)
            || description.Contains("Apple iPad", StringComparison.OrdinalIgnoreCase)
            || description.Contains("ADB Interface", StringComparison.OrdinalIgnoreCase)
            || driverName.Contains("wpdmtp", StringComparison.OrdinalIgnoreCase)
            || driverName.Contains("winusb", StringComparison.OrdinalIgnoreCase) && vidHex is "04E8" or "18D1" or "2717" or "22D9" or "05AC")
        {
            return ("MOBILE_MTP", "Điện thoại / Thiết bị Di động (MTP/ADB)", false, false, false);
        }

        if (className.Equals("Net", StringComparison.OrdinalIgnoreCase)
            || IsUsbNetworkDescription(description, driverName)
            || driverName.Contains("rndis", StringComparison.OrdinalIgnoreCase))
        {
            return ("USB_NETWORK", "Card mạng USB / Chia mạng 4G (RNDIS)", false, true, false);
        }

        if (className.Equals("Ports", StringComparison.OrdinalIgnoreCase)
            || description.Contains("Serial", StringComparison.OrdinalIgnoreCase)
            || description.Contains("CH340", StringComparison.OrdinalIgnoreCase)
            || description.Contains("CP210", StringComparison.OrdinalIgnoreCase)
            || description.Contains("Arduino", StringComparison.OrdinalIgnoreCase)
            || vidHex is "1A86" or "10C4" or "0403" or "2341" or "303A" or "2E8A")
        {
            return ("USB_SERIAL_IOT", "Mạch Nhúng / Cổng COM USB (IoT)", false, false, false);
        }

        if (className.Equals("Camera", StringComparison.OrdinalIgnoreCase)
            || className.Equals("Image", StringComparison.OrdinalIgnoreCase)
            || className.Equals("Media", StringComparison.OrdinalIgnoreCase)
            || className.Equals("AudioEndpoint", StringComparison.OrdinalIgnoreCase)
            || description.Contains("WebCam", StringComparison.OrdinalIgnoreCase)
            || description.Contains("Audio", StringComparison.OrdinalIgnoreCase)
            || driverName.Contains("usbvideo", StringComparison.OrdinalIgnoreCase)
            || driverName.Contains("usbaudio", StringComparison.OrdinalIgnoreCase))
        {
            return ("USB_AUDIO_VIDEO", "Webcam / Thiết bị Âm thanh USB", false, false, false);
        }

        if (className.Equals("HIDClass", StringComparison.OrdinalIgnoreCase)
            || className.Equals("Keyboard", StringComparison.OrdinalIgnoreCase)
            || className.Equals("Mouse", StringComparison.OrdinalIgnoreCase)
            || description.Contains("Input Device", StringComparison.OrdinalIgnoreCase)
            || description.Contains("Keyboard", StringComparison.OrdinalIgnoreCase)
            || description.Contains("Mouse", StringComparison.OrdinalIgnoreCase))
        {
            return ("USB_HID", "Bàn phím / Chuột USB (HID)", false, false, false);
        }

        return ("USB_OTHER", "Thiết bị Ngoại vi USB", false, false, false);
    }

    private static int ScoreChildInterfaceSpecificity(string desc, string cls, string drv)
    {
        if (cls.Equals("DiskDrive", StringComparison.OrdinalIgnoreCase) || drv.Contains("usbstor", StringComparison.OrdinalIgnoreCase)) return 100;
        if (cls.Equals("Net", StringComparison.OrdinalIgnoreCase) || IsUsbNetworkDescription(desc, drv)) return 95;
        if (cls.Equals("WPD", StringComparison.OrdinalIgnoreCase) || desc.Contains("MTP", StringComparison.OrdinalIgnoreCase)) return 90;
        if (cls.Equals("Ports", StringComparison.OrdinalIgnoreCase)) return 85;
        if (cls.Equals("Camera", StringComparison.OrdinalIgnoreCase) || desc.Contains("WebCam", StringComparison.OrdinalIgnoreCase)) return 80;
        if (cls.Equals("Media", StringComparison.OrdinalIgnoreCase) || desc.Contains("Audio", StringComparison.OrdinalIgnoreCase)) return 70;
        if (cls.Equals("HIDClass", StringComparison.OrdinalIgnoreCase)) return 60;
        return 10;
    }

    private static string FriendlyDeviceName(string rawDescription, string className, string vendorName, string vidPid)
    {
        var desc = string.IsNullOrWhiteSpace(rawDescription) ? "Thiết bị USB" : rawDescription.Trim();
        if ((desc.Equals("USB Input Device", StringComparison.OrdinalIgnoreCase)
             || desc.Equals("USB Composite Device", StringComparison.OrdinalIgnoreCase))
            && !string.IsNullOrWhiteSpace(vendorName)
            && !vendorName.StartsWith("VID ", StringComparison.OrdinalIgnoreCase)
            && vendorName != "Không rõ")
        {
            return $"{vendorName} — {desc}";
        }

        return desc;
    }

    private async Task NotifyAndSyncFindingsAsync(
        UsbGuardCheckResult result,
        UsbGuardCheckResult? previous,
        UsbHardwareGuardSettings cfg,
        UsbHardwareGuardState state,
        CancellationToken ct)
    {
        if (result.Findings.Count > 0)
        {
            var sig = string.Join("|", result.Findings
                .OrderBy(f => f.DeviceKey)
                .Select(f => $"{f.AlertCode}:{f.DeviceKey}:{f.Severity}"));

            var now = DateTime.UtcNow;
            var shouldSendTelegram = cfg.NotifyTelegram;
            if (_alertCooldown.TryGetValue("usb:guard", out var last)
                && string.Equals(last.Signature, sig, StringComparison.Ordinal))
            {
                shouldSendTelegram = shouldSendTelegram && (now - last.SentUtc).TotalMinutes >= cfg.AlertCooldownMinutes;
            }

            var title = result.ExamStrictActive
                ? $"KHẨN CẤP PHÒNG THI: Phát hiện {result.Findings.Count} thiết bị USB / Phần cứng vi phạm!"
                : $"Cảnh báo Phần cứng: Phát hiện {result.Findings.Count} thiết bị USB lạ cắm vào máy!";
            var details = string.Join("; ", result.Findings.Take(3).Select(f =>
                $"{f.Name} [{f.VidPid}] — {f.Reason}"));

            if (shouldSendTelegram)
            {
                var (ok, _) = await _telegramService.NotifySecurityWatchdogAlertAsync(
                    result.Status,
                    $"Cổng USB ({Environment.MachineName})",
                    title,
                    details,
                    isRecovery: false,
                    ct);
                _alertCooldown["usb:guard"] = (sig, now);

                if (ok && state.Events.Count > 0)
                {
                    state.Events[0].TelegramSent = true;
                }
            }
            else if (!_alertCooldown.ContainsKey("usb:guard"))
            {
                _alertCooldown["usb:guard"] = (sig, now);
            }

            if (cfg.SyncAlertsToIncidents)
            {
                await SyncUsbFindingToIncidentsAsync(result, title, details, ct);
            }
        }
        else if (previous != null && previous.Findings.Count > 0)
        {
            _alertCooldown.TryRemove("usb:guard", out _);
            if (cfg.SyncAlertsToIncidents)
            {
                await ResolveOpenUsbIncidentsAsync(ct);
            }
            if (cfg.NotifyTelegram)
            {
                await _telegramService.NotifySecurityWatchdogAlertAsync(
                    "Info",
                    $"Cổng USB ({Environment.MachineName})",
                    "Cổng USB đã trở về trạng thái an toàn",
                    result.Summary,
                    isRecovery: true,
                    ct);
            }
        }
    }

    private async Task SyncUsbFindingToIncidentsAsync(
        UsbGuardCheckResult result,
        string title,
        string details,
        CancellationToken ct)
    {
        try
        {
            using var scope = _scopeFactory.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();

            var targetNode = await db.NetworkNodes.FirstOrDefaultAsync(n => n.HostAddress == "127.0.0.1", ct)
                             ?? await db.NetworkNodes.FirstOrDefaultAsync(ct);
            if (targetNode == null) return;

            var alertTitle = $"[USB Guard] {title}";
            var now = DateTime.UtcNow;
            var sev = result.Status == "Critical" ? AlertSeverity.Critical : AlertSeverity.Warning;
            var existingOpen = await db.IncidentAlerts
                .FirstOrDefaultAsync(a => !a.IsResolved && a.Title.StartsWith("[USB Guard]"), ct);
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
                SuggestedAction = "Mở trang Giám sát USB & Phần cứng (/UsbGuard) để kiểm tra thiết bị vừa cắm, rút thiết bị trái phép hoặc duyệt vào Kho Phần cứng Tin cậy.",
                IsResolved = false,
                OccurrenceCount = 1,
                CreatedAt = now,
                LastSeenAt = now
            });

            await db.SaveChangesAsync(ct);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Không thể đồng bộ cảnh báo USB Guard sang IncidentAlerts.");
        }
    }

    private async Task ResolveOpenUsbIncidentsAsync(CancellationToken ct)
    {
        try
        {
            using var scope = _scopeFactory.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
            var openList = await db.IncidentAlerts
                .Where(a => !a.IsResolved && a.Title.StartsWith("[USB Guard]"))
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

    private void ReevaluateCachedState(UsbHardwareGuardSettings cfg)
    {
        var state = GetState();
        if (state.LastResult.CurrentDevices.Count == 0)
        {
            OnStateChanged?.Invoke();
            return;
        }

        var nowVn = VietnamTimeHelper.Format(DateTime.UtcNow);
        state.LastResult = AnalyzeUsbDevices(
            state.LastResult.CurrentDevices,
            cfg,
            IsExamStrictActive(cfg),
            nowVn,
            state.LastResult.ScanDurationMs);
        SaveState(state);
        OnStateChanged?.Invoke();
    }

    private static void PrependEvent(UsbHardwareGuardState state, UsbGuardEventItem item)
    {
        state.Events.Insert(0, item);
        if (state.Events.Count > MaxStoredEvents)
        {
            state.Events = state.Events.Take(MaxStoredEvents).ToList();
        }
    }

    private void SaveSettings(UsbHardwareGuardSettings settings)
    {
        lock (_fileLock)
        {
            var normalized = NormalizeSettings(settings);
            _cachedSettings = normalized;
            SaveSettingsInternal(normalized);
        }
    }

    private void SaveSettingsInternal(UsbHardwareGuardSettings settings)
    {
        var json = JsonSerializer.Serialize(settings, JsonOptions);
        File.WriteAllText(_settingsPath, json);
    }

    private void SaveState(UsbHardwareGuardState state)
    {
        lock (_fileLock)
        {
            _cachedState = state;
            var json = JsonSerializer.Serialize(state, JsonOptions);
            File.WriteAllText(_statePath, json);
        }
    }

    private static UsbHardwareGuardSettings CloneSettings(UsbHardwareGuardSettings s) => new()
    {
        Enabled = s.Enabled,
        PollIntervalSeconds = s.PollIntervalSeconds,
        HideSystemHubsAndInternal = s.HideSystemHubsAndInternal,
        StrictExamUsbAlertMode = s.StrictExamUsbAlertMode,
        LinkWithProxyExamMode = s.LinkWithProxyExamMode,
        NotifyTelegram = s.NotifyTelegram,
        SyncAlertsToIncidents = s.SyncAlertsToIncidents,
        AlertCooldownMinutes = s.AlertCooldownMinutes,
        TrustedDevices = s.TrustedDevices.ToList(),
        BannedDevices = s.BannedDevices.ToList()
    };

    public static bool IsDeviceTrusted(UsbDetectedDevice dev, IReadOnlyCollection<UsbTrustedDeviceItem>? trustedDevices)
    {
        if (trustedDevices == null || trustedDevices.Count == 0)
        {
            return false;
        }

        if (trustedDevices.Any(t => string.Equals(t.DeviceKey, dev.DeviceKey, StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        // Với chuột/bàn phím/webcam không có Serial Number (Serial = "-"), Windows đổi hậu tố cổng khi cắm sang lỗ USB khác.
        // Cho phép khớp theo cặp VID:PID đã được duyệt trong cùng nhóm HID/Audio-Video (không áp dụng cho USB lưu trữ hay 4G).
        var noSerial = string.IsNullOrWhiteSpace(dev.SerialNumber) || dev.SerialNumber == "-";
        if (noSerial
            && dev.CategoryCode is "USB_HID" or "USB_AUDIO_VIDEO"
            && !string.IsNullOrWhiteSpace(dev.VidPid)
            && dev.VidPid != "-")
        {
            return trustedDevices.Any(t =>
                t.CategoryCode == dev.CategoryCode
                && (string.IsNullOrWhiteSpace(t.SerialNumber) || t.SerialNumber == "-")
                && string.Equals(t.VidPid, dev.VidPid, StringComparison.OrdinalIgnoreCase));
        }

        return false;
    }

    private static UsbHardwareGuardSettings NormalizeSettings(UsbHardwareGuardSettings s) => new()
    {
        Enabled = s.Enabled,
        PollIntervalSeconds = Math.Clamp(s.PollIntervalSeconds, 5, 120),
        HideSystemHubsAndInternal = s.HideSystemHubsAndInternal,
        StrictExamUsbAlertMode = s.StrictExamUsbAlertMode,
        LinkWithProxyExamMode = s.LinkWithProxyExamMode,
        NotifyTelegram = s.NotifyTelegram,
        SyncAlertsToIncidents = s.SyncAlertsToIncidents,
        AlertCooldownMinutes = Math.Clamp(s.AlertCooldownMinutes, 1, 1440),
        TrustedDevices = s.TrustedDevices ?? new List<UsbTrustedDeviceItem>(),
        BannedDevices = s.BannedDevices ?? new List<UsbBannedDeviceItem>()
    };
}
