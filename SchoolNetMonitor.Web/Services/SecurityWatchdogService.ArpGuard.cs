using Microsoft.EntityFrameworkCore;
using SchoolNetMonitor.Web.Data;
using SchoolNetMonitor.Web.Models;

namespace SchoolNetMonitor.Web.Services;

public partial class SecurityWatchdogService
{
    private static readonly Dictionary<string, string> OuiVendorMap = new(StringComparer.OrdinalIgnoreCase)
    {
        // Apple
        ["00-03-93"] = "Apple", ["00-1C-B3"] = "Apple", ["04-0C-CE"] = "Apple", ["14-10-9F"] = "Apple",
        ["28-CF-E9"] = "Apple", ["3C-07-54"] = "Apple", ["60-F8-1D"] = "Apple", ["8C-85-90"] = "Apple",
        ["A4-83-E7"] = "Apple", ["AC-BC-32"] = "Apple", ["D0-25-98"] = "Apple", ["F0-18-98"] = "Apple",
        // Samsung
        ["00-12-FB"] = "Samsung", ["00-16-32"] = "Samsung", ["10-1D-C0"] = "Samsung", ["24-4B-81"] = "Samsung",
        ["38-01-95"] = "Samsung", ["5C-0A-5B"] = "Samsung", ["78-47-1D"] = "Samsung", ["88-32-9B"] = "Samsung",
        ["A0-82-1F"] = "Samsung", ["BC-72-B1"] = "Samsung", ["CC-07-AB"] = "Samsung", ["E4-58-B8"] = "Samsung",
        // Intel
        ["00-1B-21"] = "Intel", ["00-1E-67"] = "Intel", ["18-5E-0F"] = "Intel", ["34-13-E8"] = "Intel",
        ["3C-A9-F4"] = "Intel", ["48-51-B7"] = "Intel", ["68-05-CA"] = "Intel", ["7C-7A-91"] = "Intel",
        ["80-86-F2"] = "Intel", ["94-65-9C"] = "Intel", ["A4-C4-94"] = "Intel", ["B4-6B-FC"] = "Intel",
        ["C8-58-C0"] = "Intel", ["D4-3B-04"] = "Intel", ["E8-48-B8"] = "Intel", ["F4-8C-50"] = "Intel",
        // ASUS
        ["04-92-26"] = "ASUS", ["08-60-6E"] = "ASUS", ["10-BF-48"] = "ASUS", ["1C-87-2C"] = "ASUS",
        ["2C-56-DC"] = "ASUS", ["38-D5-47"] = "ASUS", ["50-46-5D"] = "ASUS", ["60-45-CB"] = "ASUS",
        ["74-D0-2B"] = "ASUS", ["AC-9E-17"] = "ASUS", ["B0-6E-BF"] = "ASUS", ["D8-50-E6"] = "ASUS",
        ["F0-2F-74"] = "ASUS",
        // Realtek & MediaTek
        ["00-E0-4C"] = "Realtek", ["52-54-00"] = "QEMU/KVM", ["00-0C-29"] = "VMware", ["00-50-56"] = "VMware",
        ["08-00-27"] = "VirtualBox", ["00-15-5D"] = "Microsoft Hyper-V", ["00-0C-E7"] = "MediaTek",
        // TP-Link / Router / Network Gear
        ["00-27-19"] = "TP-Link", ["14-CC-20"] = "TP-Link", ["1C-3B-F3"] = "TP-Link", ["50-C7-BF"] = "TP-Link",
        ["60-E3-27"] = "TP-Link", ["98-DA-C4"] = "TP-Link", ["B0-BE-76"] = "TP-Link", ["C0-25-E9"] = "TP-Link",
        ["D8-07-B6"] = "TP-Link", ["E8-94-F6"] = "TP-Link", ["F4-F2-6D"] = "TP-Link",
        ["00-1A-A1"] = "Cisco", ["00-1B-D4"] = "Cisco", ["00-23-AB"] = "Cisco", ["C4-71-FE"] = "Cisco",
        ["00-0C-42"] = "MikroTik", ["4C-5E-0C"] = "MikroTik", ["64-D1-54"] = "MikroTik", ["D4-CA-6D"] = "MikroTik",
        ["04-18-D6"] = "Ubiquiti", ["24-A4-3C"] = "Ubiquiti", ["78-8A-20"] = "Ubiquiti", ["FC-EC-DA"] = "Ubiquiti",
        ["00-18-E7"] = "D-Link", ["1C-7E-E5"] = "D-Link", ["B8-A3-86"] = "D-Link",
        ["C8-3A-35"] = "Tenda", ["04-95-E6"] = "Tenda", ["D8-32-14"] = "Tenda",
        // Viettel / VNPT / FPT common ONT routers (ZTE, Huawei, Nokia/Alcatel, DrayTek)
        ["00-1E-10"] = "Huawei", ["28-31-52"] = "Huawei", ["48-46-FB"] = "Huawei", ["70-72-3C"] = "Huawei",
        ["80-B6-86"] = "Huawei", ["E0-19-1D"] = "Huawei", ["00-19-C6"] = "ZTE", ["34-4B-50"] = "ZTE",
        ["54-22-F8"] = "ZTE", ["74-A7-8E"] = "ZTE", ["C8-64-C7"] = "ZTE", ["F4-B8-A7"] = "ZTE",
        ["00-1D-AA"] = "DrayTek", ["14-49-BC"] = "DrayTek",
        // Xiaomi / OPPO / Dell / HP / Lenovo / Espressif
        ["28-6C-07"] = "Xiaomi", ["34-CE-00"] = "Xiaomi", ["64-09-80"] = "Xiaomi", ["7C-1D-D9"] = "Xiaomi",
        ["F8-A4-5F"] = "Xiaomi", ["00-14-22"] = "Dell", ["18-03-73"] = "Dell", ["B8-AC-6F"] = "Dell",
        ["00-1A-4B"] = "HP", ["3C-D9-2B"] = "HP", ["98-E7-F4"] = "HP",
        ["00-21-CC"] = "Lenovo", ["54-E1-AD"] = "Lenovo", ["98-FA-9B"] = "Lenovo",
        ["24-0A-C4"] = "Espressif IoT", ["30-AE-A4"] = "Espressif IoT", ["A4-CF-12"] = "Espressif IoT"
    };

    public static string NormalizeMac(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw) || raw.Trim() == "-")
        {
            return "-";
        }

        var cleaned = raw.Trim().Replace(':', '-').Replace('.', '-').ToUpperInvariant();
        if (cleaned.Length == 12 && cleaned.All(Uri.IsHexDigit))
        {
            cleaned = string.Join("-", Enumerable.Range(0, 6).Select(i => cleaned.Substring(i * 2, 2)));
        }

        return cleaned;
    }

    /// <summary>
    /// Theo chuẩn IEEE 802.3: bit thứ 2 (0x02) của byte đầu tiên = 1 và bit multicast (0x01) = 0
    /// biểu thị Locally Administered Address (MAC ngẫu nhiên / Private Wi-Fi của iOS, Android, Windows 11).
    /// </summary>
    public static bool IsLocallyAdministeredMac(string? mac)
    {
        var norm = NormalizeMac(mac);
        if (norm == "-" || norm.Length < 2)
        {
            return false;
        }

        if (!byte.TryParse(norm[..2], System.Globalization.NumberStyles.HexNumber, null, out var firstByte))
        {
            return false;
        }

        return (firstByte & 0x02) != 0 && (firstByte & 0x01) == 0;
    }

    public static string ResolveMacVendor(string? mac)
    {
        var norm = NormalizeMac(mac);
        if (norm == "-" || norm.Length < 8)
        {
            return "Không rõ";
        }

        var prefix = norm[..8];
        if (OuiVendorMap.TryGetValue(prefix, out var vendor))
        {
            return vendor;
        }

        if (IsLocallyAdministeredMac(norm))
        {
            return "MAC ngẫu nhiên (Private Wi-Fi)";
        }

        return "Hãng khác";
    }

    /// <summary>
    /// Phân tích thuần (pure logic) phục vụ cả chạy thật lẫn kiểm thử tự động:
    /// - 2B-1: Phát hiện Duplicate MAC (1 MAC giả mạo ≥ 2 IP — dấu hiệu tấn công ARP Spoofing / MITM).
    /// - 2B-2: Kiểm tra Khóa MAC Gateway (đổi MAC Router chính).
    /// - 2A-1: Phát hiện MAC nằm trong danh sách Cấm / Theo dõi (Blacklist).
    /// - 2A-2: Đối chiếu Kho MAC Tin cậy ưu tiên theo MAC (tránh báo giả khi DHCP đổi IP) + nhận diện MAC ngẫu nhiên.
    /// </summary>
    public static string ResolvePinnedMacForGateway(SecurityWatchdogSettings settings, string? gatewayIp)
    {
        var ip = (gatewayIp ?? string.Empty).Trim();
        if (string.IsNullOrWhiteSpace(ip))
        {
            return string.Empty;
        }

        if (settings.PinnedGatewayMacsByIp != null
            && settings.PinnedGatewayMacsByIp.TryGetValue(ip, out var mappedMac))
        {
            var normMapped = NormalizeMac(mappedMac);
            if (normMapped != "-") return normMapped;
        }

        if (string.Equals(ip, (settings.PinnedGatewayIp ?? string.Empty).Trim(), StringComparison.OrdinalIgnoreCase))
        {
            var normLegacy = NormalizeMac(settings.PinnedGatewayMac);
            if (normLegacy != "-") return normLegacy;
        }

        return string.Empty;
    }

    public static WatchdogLanCheckResult AnalyzeLanDevices(
        List<WatchdogLanDeviceBaseline> currentDevices,
        SecurityWatchdogSettings settings,
        string activeGatewayIp,
        string nowVn)
    {
        var gwIp = !string.IsNullOrWhiteSpace(activeGatewayIp)
            ? activeGatewayIp.Trim()
            : (settings.PinnedGatewayIp ?? string.Empty).Trim();

        // Enrich vendor, normalized MAC, randomized flag, and gateway flag
        foreach (var d in currentDevices)
        {
            d.MacAddress = NormalizeMac(d.MacAddress);
            d.IsRandomizedMac = IsLocallyAdministeredMac(d.MacAddress);
            d.Vendor = ResolveMacVendor(d.MacAddress);
            d.IsGateway = !string.IsNullOrWhiteSpace(gwIp)
                          && string.Equals(d.IpAddress, gwIp, StringComparison.OrdinalIgnoreCase);
        }

        var findings = new List<WatchdogLanFindingItem>();
        var currentGwDevice = !string.IsNullOrWhiteSpace(gwIp)
            ? currentDevices.FirstOrDefault(d => string.Equals(d.IpAddress, gwIp, StringComparison.OrdinalIgnoreCase))
            : null;
        var currentGwMac = currentGwDevice?.MacAddress ?? "-";
        var resolvedPinned = ResolvePinnedMacForGateway(settings, gwIp);
        var pinnedGwMac = string.IsNullOrWhiteSpace(resolvedPinned) ? "-" : resolvedPinned;

        // 2B-1: Duplicate MAC / ARP Spoofing MITM Detection (works even WITHOUT baseline!)
        var duplicateMacGroups = currentDevices
            .Where(d => d.MacAddress != "-" && d.MacAddress != "00-00-00-00-00-00" && d.MacAddress != "FF-FF-FF-FF-FF-FF")
            .GroupBy(d => d.MacAddress, StringComparer.OrdinalIgnoreCase)
            .Where(g => g.Select(x => x.IpAddress).Distinct(StringComparer.OrdinalIgnoreCase).Count() >= 2)
            .ToList();

        var mitmIps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var grp in duplicateMacGroups)
        {
            var ips = grp.Select(x => x.IpAddress).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(x => x).ToList();
            foreach (var ip in ips) mitmIps.Add(ip);

            var involvesGateway = !string.IsNullOrWhiteSpace(gwIp)
                                  && ips.Any(ip => string.Equals(ip, gwIp, StringComparison.OrdinalIgnoreCase));
            var ipListText = string.Join(", ", ips);
            var primaryIp = involvesGateway ? gwIp : ips[0];
            var sample = grp.First();

            findings.Add(new WatchdogLanFindingItem
            {
                CategoryCode = "ARP_MITM",
                IpAddress = primaryIp,
                MacAddress = grp.Key,
                ExpectedMac = involvesGateway && pinnedGwMac != "-" ? pinnedGwMac : "Mỗi IP phải có MAC riêng",
                Hostname = sample.Hostname,
                Vendor = sample.Vendor,
                IsRandomizedMac = sample.IsRandomizedMac,
                RelatedIps = ipListText,
                ChangeType = involvesGateway
                    ? $"[MITM KHẨN CẤP] Trùng MAC với Gateway! 1 MAC đang giả mạo {ips.Count} IP ({ipListText})"
                    : $"[ARP Spoofing] 1 MAC trùng trên {ips.Count} địa chỉ IP ({ipListText})",
                Severity = "Critical"
            });
        }

        // 2B-2: Gateway MAC Lock Check
        string gatewayStatus;
        var gatewayMacChanged = false;
        if (string.IsNullOrWhiteSpace(gwIp))
        {
            gatewayStatus = "Không có Gateway";
        }
        else if (pinnedGwMac == "-")
        {
            gatewayStatus = currentGwMac != "-" ? "Chưa khóa MAC" : "Chưa thấy ARP Gateway";
        }
        else if (currentGwMac == "-")
        {
            gatewayStatus = "Chưa thấy ARP Gateway";
        }
        else if (!string.Equals(currentGwMac, pinnedGwMac, StringComparison.OrdinalIgnoreCase))
        {
            gatewayMacChanged = true;
            gatewayStatus = "CẢNH BÁO: ĐỔI MAC GATEWAY!";
            findings.Add(new WatchdogLanFindingItem
            {
                CategoryCode = "GATEWAY_MAC_CHANGED",
                IpAddress = gwIp,
                MacAddress = currentGwMac,
                ExpectedMac = pinnedGwMac,
                Hostname = currentGwDevice?.Hostname ?? "Router / Gateway",
                Vendor = ResolveMacVendor(currentGwMac),
                IsRandomizedMac = IsLocallyAdministeredMac(currentGwMac),
                RelatedIps = gwIp,
                ChangeType = $"Đổi MAC Gateway ({gwIp}) so với MAC đã khóa — nghi giả mạo Router (MITM)!",
                Severity = "Critical"
            });
        }
        else
        {
            gatewayStatus = "Khớp MAC đã khóa (An toàn)";
        }

        // 2A-1: Banned / Blacklisted MACs
        var bannedByMac = (settings.BannedMacDevices ?? new List<WatchdogBannedMacItem>())
            .Where(b => NormalizeMac(b.MacAddress) != "-")
            .GroupBy(b => NormalizeMac(b.MacAddress), StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

        foreach (var cur in currentDevices)
        {
            if (cur.MacAddress != "-" && bannedByMac.TryGetValue(cur.MacAddress, out var banned))
            {
                findings.Add(new WatchdogLanFindingItem
                {
                    CategoryCode = "BANNED_MAC",
                    IpAddress = cur.IpAddress,
                    MacAddress = cur.MacAddress,
                    ExpectedMac = "Nằm trong Danh sách Cấm",
                    Hostname = cur.Hostname,
                    Vendor = cur.Vendor,
                    IsRandomizedMac = cur.IsRandomizedMac,
                    ChangeType = string.IsNullOrWhiteSpace(banned.Reason)
                        ? "Thiết bị thuộc Danh sách Cấm (Blacklist MAC) xuất hiện trở lại!"
                        : $"MAC bị cấm xuất hiện lại ({banned.Reason})",
                    Severity = "Critical"
                });
            }
        }

        // 2A-2: Trusted MAC Baseline Verification (MAC-first to avoid false positives when DHCP rotates IP!)
        var baselineList = settings.LanBaselineDevices ?? new List<WatchdogLanDeviceBaseline>();
        var trustedMacs = baselineList
            .Select(d => NormalizeMac(d.MacAddress))
            .Where(m => m != "-")
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        var baselineByIp = baselineList
            .Where(d => !string.IsNullOrWhiteSpace(d.IpAddress) && d.IpAddress != "-")
            .GroupBy(d => d.IpAddress, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

        if (settings.MonitorLanDevices && baselineList.Count > 0)
        {
            foreach (var cur in currentDevices)
            {
                // Skip if already flagged as banned or gateway changed
                if (bannedByMac.ContainsKey(cur.MacAddress)) continue;
                if (gatewayMacChanged && cur.IsGateway) continue;

                // 1) Known Trusted MAC -> Safe (even if DHCP gave it a different IP!)
                if (cur.MacAddress != "-" && trustedMacs.Contains(cur.MacAddress))
                {
                    continue;
                }

                // 2) Same IP as a trusted entry, but DIFFERENT MAC -> Possible MAC/ARP spoofing
                if (baselineByIp.TryGetValue(cur.IpAddress, out var expectedIpEntry))
                {
                    var expMac = NormalizeMac(expectedIpEntry.MacAddress);
                    if (cur.MacAddress != "-" && expMac != "-"
                        && !string.Equals(cur.MacAddress, expMac, StringComparison.OrdinalIgnoreCase))
                    {
                        if (!mitmIps.Contains(cur.IpAddress))
                        {
                            findings.Add(new WatchdogLanFindingItem
                            {
                                CategoryCode = "MAC_CHANGED",
                                IpAddress = cur.IpAddress,
                                MacAddress = cur.MacAddress,
                                ExpectedMac = expMac,
                                Hostname = cur.Hostname,
                                Vendor = cur.Vendor,
                                IsRandomizedMac = cur.IsRandomizedMac,
                                ChangeType = cur.IsRandomizedMac
                                    ? "Đổi MAC trên IP đã lưu (Thiết bị dùng MAC ngẫu nhiên / Private Wi-Fi)"
                                    : "Đổi địa chỉ MAC trên IP đã lưu (Nghi ARP/MAC Spoofing)",
                                Severity = cur.IsRandomizedMac ? "Warning" : "Critical"
                            });
                        }
                        continue;
                    }

                    // IP matched and either MAC unavailable -> trust
                    continue;
                }

                // 3) Brand-new unknown MAC & IP -> Rogue Device!
                if (settings.IgnoreRandomizedMacAlerts && cur.IsRandomizedMac)
                {
                    continue;
                }

                findings.Add(new WatchdogLanFindingItem
                {
                    CategoryCode = "ROGUE_MAC",
                    IpAddress = cur.IpAddress,
                    MacAddress = cur.MacAddress,
                    ExpectedMac = "Chưa có trong Kho MAC Tin cậy",
                    Hostname = cur.Hostname,
                    Vendor = cur.Vendor,
                    IsRandomizedMac = cur.IsRandomizedMac,
                    ChangeType = cur.IsRandomizedMac
                        ? "Thiết bị lạ mới kết nối (MAC ngẫu nhiên — điện thoại/laptop bật Private Wi-Fi)"
                        : $"Thiết bị lạ mới kết nối LAN ({cur.Vendor})",
                    Severity = "Warning"
                });
            }
        }

        var mitmCount = findings.Count(f => f.CategoryCode == "ARP_MITM");
        var bannedCount = findings.Count(f => f.CategoryCode == "BANNED_MAC");
        var macChangedCount = findings.Count(f => f.CategoryCode is "GATEWAY_MAC_CHANGED" or "MAC_CHANGED");
        var rogueCount = findings.Count(f => f.CategoryCode == "ROGUE_MAC");
        var randomCount = currentDevices.Count(d => d.IsRandomizedMac);

        var hasCritical = findings.Any(f => f.Severity == "Critical");
        var hasWarning = findings.Any(f => f.Severity == "Warning");
        var status = hasCritical ? "Critical" : (hasWarning ? "Warning" : "OK");

        string summary;
        if (findings.Count == 0)
        {
            summary = baselineList.Count == 0
                ? $"Cảm biến ARP MITM đang bảo vệ ({currentDevices.Count} thiết bị ARP, 0 trùng MAC). Bấm chốt Kho MAC Tin cậy để bật báo thiết bị lạ."
                : $"An toàn: {currentDevices.Count} thiết bị khớp Kho MAC Tin cậy ({baselineList.Count} MAC), 0 trùng MAC MITM, Gateway ổn định.";
        }
        else
        {
            var parts = new List<string>();
            if (mitmCount > 0) parts.Add($"{mitmCount} trùng MAC (ARP MITM)");
            if (gatewayMacChanged) parts.Add("ĐỔI MAC GATEWAY");
            if (bannedCount > 0) parts.Add($"{bannedCount} MAC bị cấm");
            if (macChangedCount > 0 && !gatewayMacChanged) parts.Add($"{macChangedCount} đổi MAC");
            if (rogueCount > 0) parts.Add($"{rogueCount} thiết bị lạ");
            summary = "Cảnh báo LAN/ARP: " + string.Join(", ", parts) + "!";
        }

        return new WatchdogLanCheckResult
        {
            CheckedAtVn = nowVn,
            LastFastArpCheckVn = nowVn,
            Status = status,
            GatewayIp = string.IsNullOrWhiteSpace(gwIp) ? "-" : gwIp,
            PinnedGatewayMac = pinnedGwMac,
            CurrentGatewayMac = currentGwMac,
            GatewayStatus = gatewayStatus,
            BaselineCount = baselineList.Count,
            CurrentDetectedCount = currentDevices.Count,
            RogueCount = rogueCount,
            MacChangedCount = macChangedCount,
            DuplicateMacMitmCount = mitmCount,
            BannedDetectedCount = bannedCount,
            RandomizedMacCount = randomCount,
            Findings = findings
                .OrderByDescending(f => f.Severity == "Critical")
                .ThenBy(f => f.IpAddress)
                .ToList(),
            CurrentDevices = currentDevices,
            Summary = summary
        };
    }

    public bool IsDueForFastArpGuard()
    {
        var settings = GetSettings();
        if (!settings.Enabled || !settings.EnableFastArpGuard)
        {
            return false;
        }

        var state = GetState();
        if (!state.LastFastArpCheckUtc.HasValue)
        {
            return true;
        }

        return (DateTime.UtcNow - state.LastFastArpCheckUtc.Value).TotalSeconds >= settings.FastArpIntervalSeconds;
    }

    /// <summary>
    /// Quét ARP thụ động siêu nhẹ mỗi 30 giây (không Ping flood): phát hiện ARP Spoofing MITM, Đổi MAC Gateway,
    /// MAC bị cấm và thiết bị lạ mới xuất hiện trong bảng ARP, đồng bộ cảnh báo lên Telegram và Dashboard/Incidents.
    /// </summary>
    public async Task<WatchdogLanCheckResult?> RunFastArpGuardCheckAsync(string triggerSource = "ARP Guard 30s", CancellationToken ct = default)
    {
        if (!await _scanLock.WaitAsync(0, ct))
        {
            return null;
        }

        try
        {
            var settings = GetSettings();
            var prevState = GetState();
            var nowUtc = DateTime.UtcNow;
            var nowVn = VietnamTimeHelper.Format(nowUtc);

            // Passive ARP table read + local NICs (zero ping flood, ~10ms)
            var currentDevices = await DiscoverCurrentLanDevicesAsync(activePingSweep: false, ct);
            var profile = _inspector.GetActiveNetworkProfile();

            // Auto-pin Gateway MAC once on first sight for THIS Gateway IP so switching Wi-Fi/Hotspot networks never triggers false MITM alarms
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

            if (currentDevices.Count == 0)
            {
                prevState.LastFastArpCheckUtc = nowUtc;
                SaveState(prevState);
                return prevState.LanResult;
            }

            var lanResult = AnalyzeLanDevices(currentDevices, settings, profile.GatewayIp, nowVn);
            var lanEv = await NotifyAndSyncLanFindingsAsync(lanResult, prevState.LanResult, settings, ct);

            prevState.LastFastArpCheckUtc = nowUtc;
            prevState.LanResult = lanResult;
            if (lanEv != null)
            {
                PrependEvent(prevState, lanEv);
            }

            SaveState(prevState);
            return lanResult;
        }
        finally
        {
            _scanLock.Release();
        }
    }

    public async Task<(bool Success, string Message)> PinCurrentGatewayMacAsync(CancellationToken ct = default)
    {
        var profile = _inspector.GetActiveNetworkProfile();
        if (string.IsNullOrWhiteSpace(profile.GatewayIp))
        {
            return (false, "Không phát hiện địa chỉ Gateway mặc định trên card mạng đang kết nối.");
        }

        // Ping gateway once so Windows refreshes its ARP entry cleanly
        try
        {
            using var ping = new System.Net.NetworkInformation.Ping();
            await ping.SendPingAsync(profile.GatewayIp, 500);
        }
        catch { }

        var arp = await _inspector.GetCurrentArpTableAsync(ct);
        if (!arp.TryGetValue(profile.GatewayIp, out var rawMac) || NormalizeMac(rawMac) == "-")
        {
            return (false, $"Chưa đọc được địa chỉ MAC của Gateway {profile.GatewayIp} trong bảng ARP.");
        }

        var mac = NormalizeMac(rawMac);
        var settings = GetSettings();
        settings.PinnedGatewayIp = profile.GatewayIp;
        settings.PinnedGatewayMac = mac;
        settings.PinnedGatewayMacsByIp[profile.GatewayIp] = mac;
        SaveSettings(settings);
        _alertCooldown.TryRemove("lan:watchdog", out _);

        var nowVn = VietnamTimeHelper.Format(DateTime.UtcNow);
        var state = GetState();
        if (state.LanResult != null)
        {
            if (state.LanResult.CurrentDevices.Count > 0)
            {
                state.LanResult = AnalyzeLanDevices(state.LanResult.CurrentDevices, settings, profile.GatewayIp, nowVn);
            }
            else
            {
                state.LanResult.GatewayIp = profile.GatewayIp;
                state.LanResult.PinnedGatewayMac = mac;
                state.LanResult.CurrentGatewayMac = mac;
                state.LanResult.GatewayStatus = "Khớp MAC đã khóa (An toàn)";
            }
        }
        PrependEvent(state, new WatchdogEventItem
        {
            TimestampVn = nowVn,
            Category = "Khóa MAC Gateway",
            Severity = "Info",
            TargetName = $"Gateway {profile.GatewayIp}",
            Title = "Đã khóa chuẩn địa chỉ MAC Gateway",
            Details = $"Gateway {profile.GatewayIp} được khóa cố định với MAC {mac} ({ResolveMacVendor(mac)})."
        });
        SaveState(state);

        return (true, $"Đã khóa MAC chuẩn cho Gateway {profile.GatewayIp}: {mac} ({ResolveMacVendor(mac)}).");
    }

    public (bool Success, string Message) BanMacDevice(string macAddress, string lastSeenIp, string reason)
    {
        var normMac = NormalizeMac(macAddress);
        if (normMac == "-")
        {
            return (false, "Địa chỉ MAC không hợp lệ để đưa vào Danh sách Cấm.");
        }

        var settings = GetSettings();
        if (string.Equals(normMac, NormalizeMac(settings.PinnedGatewayMac), StringComparison.OrdinalIgnoreCase))
        {
            return (false, "Không thể đưa địa chỉ MAC của Router / Gateway vào Danh sách Cấm!");
        }

        settings.LanBaselineDevices.RemoveAll(d => string.Equals(NormalizeMac(d.MacAddress), normMac, StringComparison.OrdinalIgnoreCase));
        settings.BannedMacDevices.RemoveAll(b => string.Equals(NormalizeMac(b.MacAddress), normMac, StringComparison.OrdinalIgnoreCase));
        settings.BannedMacDevices.Add(new WatchdogBannedMacItem
        {
            MacAddress = normMac,
            LastSeenIp = string.IsNullOrWhiteSpace(lastSeenIp) ? "-" : lastSeenIp.Trim(),
            Reason = string.IsNullOrWhiteSpace(reason) ? "Thiết bị trái phép / theo dõi đặc biệt" : reason.Trim(),
            BannedAtVn = VietnamTimeHelper.Format(DateTime.UtcNow)
        });
        SaveSettings(settings);
        _alertCooldown.TryRemove("lan:watchdog", out _);
        ReevaluateCachedLanState(settings);

        return (true, $"Đã đưa MAC {normMac} vào Danh sách Cấm (Blacklist). Nếu xuất hiện trên mạng sẽ báo động Critical ngay.");
    }

    public void UnbanMacDevice(string macAddress)
    {
        var normMac = NormalizeMac(macAddress);
        var settings = GetSettings();
        settings.BannedMacDevices.RemoveAll(b => string.Equals(NormalizeMac(b.MacAddress), normMac, StringComparison.OrdinalIgnoreCase));
        SaveSettings(settings);
        _alertCooldown.TryRemove("lan:watchdog", out _);
        ReevaluateCachedLanState(settings);
    }

    private void ReevaluateCachedLanState(SecurityWatchdogSettings settings)
    {
        var state = GetState();
        if (state.LanResult == null || state.LanResult.CurrentDevices.Count == 0)
        {
            return;
        }

        var profile = _inspector.GetActiveNetworkProfile();
        var gwIp = !string.IsNullOrWhiteSpace(profile.GatewayIp)
            ? profile.GatewayIp
            : (state.LanResult.GatewayIp != "-" ? state.LanResult.GatewayIp : settings.PinnedGatewayIp);
        var nowVn = VietnamTimeHelper.Format(DateTime.UtcNow);
        state.LanResult = AnalyzeLanDevices(state.LanResult.CurrentDevices, settings, gwIp, nowVn);
        SaveState(state);
    }

    private async Task<WatchdogEventItem?> NotifyAndSyncLanFindingsAsync(
        WatchdogLanCheckResult result,
        WatchdogLanCheckResult? previous,
        SecurityWatchdogSettings settings,
        CancellationToken ct)
    {
        WatchdogEventItem? ev = null;
        if (result.Findings.Count > 0)
        {
            var sig = string.Join("|", result.Findings
                .OrderBy(f => f.CategoryCode)
                .ThenBy(f => f.IpAddress)
                .Select(f => $"{f.CategoryCode}:{f.IpAddress}:{f.MacAddress}:{f.Severity}"));
            var preview = string.Join("; ", result.Findings.Take(4).Select(f => $"{f.IpAddress} [{f.MacAddress}] — {f.ChangeType}"));
            var title = result.DuplicateMacMitmCount > 0
                ? "KHẨN CẤP: Phát hiện Tấn công Giả mạo ARP (Duplicate MAC MITM)!"
                : result.GatewayStatus.Contains("ĐỔI MAC")
                    ? "KHẨN CẤP: Địa chỉ MAC Router Gateway bị thay đổi!"
                    : result.BannedDetectedCount > 0
                        ? $"CẢNH BÁO: Phát hiện {result.BannedDetectedCount} MAC bị cấm trong mạng LAN!"
                        : result.MacChangedCount > 0
                            ? "Cảnh báo Đổi MAC / Nghi ARP Spoofing trên LAN!"
                            : $"Phát hiện {result.RogueCount} thiết bị lạ chưa có trong Kho MAC Tin cậy!";

            ev = await MaybeNotifyEventAsync(
                "lan:watchdog",
                sig,
                "Bảo vệ LAN / ARP",
                result.Status,
                "Mạng LAN Nội bộ",
                title,
                preview,
                settings,
                isRecovery: false,
                ct);

            if (settings.SyncAlertsToIncidents)
            {
                await SyncLanFindingsToIncidentsAsync(result, title, preview, ct);
            }
        }
        else if (previous != null && previous.Status is "Critical" or "Warning")
        {
            ev = await MaybeNotifyEventAsync(
                "lan:watchdog",
                "recovered",
                "Bảo vệ LAN / ARP",
                "Info",
                "Mạng LAN Nội bộ",
                "Mạng LAN & ARP đã trở về trạng thái an toàn",
                result.Summary,
                settings,
                isRecovery: true,
                ct);

            if (settings.SyncAlertsToIncidents)
            {
                await ResolveOpenPrefixIncidentsAsync("[LAN/ARP]", ct);
            }
        }

        return ev;
    }

    private async Task SyncLanFindingsToIncidentsAsync(
        WatchdogLanCheckResult result,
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

            var alertTitle = $"[LAN/ARP] {title}";
            var now = DateTime.UtcNow;
            var sev = result.Status == "Critical" ? AlertSeverity.Critical : AlertSeverity.Warning;
            var existingOpen = await db.IncidentAlerts
                .FirstOrDefaultAsync(a => !a.IsResolved && a.Title.StartsWith("[LAN/ARP]"), ct);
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

            var suggestedAction = result.DuplicateMacMitmCount > 0 || result.GatewayStatus.Contains("ĐỔI MAC")
                ? "Kiểm tra ngay máy đang giả mạo MAC trên trang /SecurityWatchdog (Tab 3), rút cáp hoặc chặn MAC trên Router/Switch."
                : "Mở trang Giám sát An ninh Định kỳ (/SecurityWatchdog → Tab 3) để duyệt thiết bị vào Kho MAC Tin cậy hoặc đưa vào Danh sách Cấm.";

            db.IncidentAlerts.Add(new IncidentAlert
            {
                NodeId = targetNode.Id,
                Title = alertTitle,
                Severity = sev,
                RootCauseHint = details,
                SuggestedAction = suggestedAction,
                IsResolved = false,
                OccurrenceCount = 1,
                CreatedAt = now,
                LastSeenAt = now
            });

            await db.SaveChangesAsync(ct);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Không thể đồng bộ cảnh báo LAN/ARP sang bảng IncidentAlerts.");
        }
    }

    private async Task ResolveOpenPrefixIncidentsAsync(string titlePrefix, CancellationToken ct)
    {
        try
        {
            using var scope = _scopeFactory.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
            var openList = await db.IncidentAlerts
                .Where(a => !a.IsResolved && a.Title.StartsWith(titlePrefix))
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
}
