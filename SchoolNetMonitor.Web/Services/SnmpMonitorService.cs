using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using SchoolNetMonitor.Web.Models;

namespace SchoolNetMonitor.Web.Services;

/// <summary>
/// Bộ thu thập SNMP v2c (RFC 1157 / RFC 3416 ASN.1 BER thuần C# qua UDP) truy vấn MIB-II (system &amp; ifTable)
/// tính băng thông từng cổng Switch/Router (In/Out Mbps từ ΔifInOctets/ΔifOutOctets) kèm Local SNMP Agent UDP :1161.
/// </summary>
public class SnmpMonitorService : IDisposable
{
    public const string OidSysDescr = "1.3.6.1.2.1.1.1.0";
    public const string OidSysUpTime = "1.3.6.1.2.1.1.3.0";
    public const string OidSysName = "1.3.6.1.2.1.1.5.0";
    public const string OidSysLocation = "1.3.6.1.2.1.1.6.0";
    public const string OidIfTablePrefix = "1.3.6.1.2.1.2.2.1.";

    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    private readonly string _settingsPath;
    private readonly ILogger<SnmpMonitorService> _logger;
    private readonly object _fileLock = new();
    private readonly object _agentLock = new();
    private readonly ConcurrentDictionary<string, (DateTime TimestampUtc, ulong InOctets, ulong OutOctets)> _octetHistory = new();

    private UdpClient? _localAgentUdp;
    private CancellationTokenSource? _localAgentCts;
    private Task? _localAgentTask;
    private bool _localAgentRunning;
    private int _activeAgentPort;

    public SnmpMonitorService(IWebHostEnvironment env, ILogger<SnmpMonitorService> logger)
    {
        var appDataDir = Path.Combine(env.ContentRootPath, "App_Data");
        Directory.CreateDirectory(appDataDir);
        _settingsPath = Path.Combine(appDataDir, "snmp-settings.json");
        _logger = logger;

        EnsureDefaultSettings();
    }

    public bool IsLocalAgentRunning => _localAgentRunning;
    public int ActiveLocalAgentPort => _activeAgentPort;

    public SnmpMonitorSettings GetSettings()
    {
        lock (_fileLock)
        {
            if (!File.Exists(_settingsPath))
            {
                return CreateDefaultSettings();
            }

            try
            {
                var json = File.ReadAllText(_settingsPath, Encoding.UTF8);
                return JsonSerializer.Deserialize<SnmpMonitorSettings>(json) ?? CreateDefaultSettings();
            }
            catch
            {
                return CreateDefaultSettings();
            }
        }
    }

    public void SaveSettings(SnmpMonitorSettings settings)
    {
        settings.LocalAgentPort = Math.Clamp(settings.LocalAgentPort <= 0 ? 1161 : settings.LocalAgentPort, 161, 65535);
        settings.LocalAgentCommunity = string.IsNullOrWhiteSpace(settings.LocalAgentCommunity) ? "public" : settings.LocalAgentCommunity.Trim();

        lock (_fileLock)
        {
            File.WriteAllText(_settingsPath, JsonSerializer.Serialize(settings, JsonOptions), Encoding.UTF8);
        }
    }

    public (bool Success, string Message) AddTarget(SnmpTargetProfile target)
    {
        var host = (target.Host ?? string.Empty).Trim();
        if (string.IsNullOrWhiteSpace(host))
        {
            return (false, "Vui lòng nhập IP hoặc Hostname thiết bị Switch/Router.");
        }

        var cfg = GetSettings();
        target.Id = Guid.NewGuid().ToString("N")[..10];
        target.Host = host;
        target.Port = Math.Clamp(target.Port <= 0 ? 161 : target.Port, 1, 65535);
        target.Community = string.IsNullOrWhiteSpace(target.Community) ? "public" : target.Community.Trim();
        target.Name = string.IsNullOrWhiteSpace(target.Name) ? $"Switch/Router ({host})" : target.Name.Trim();
        target.BuildingLocation = string.IsNullOrWhiteSpace(target.BuildingLocation) ? "Khuôn viên Trường" : target.BuildingLocation.Trim();

        cfg.SavedTargets.Add(target);
        SaveSettings(cfg);
        return (true, $"Đã lưu thiết bị SNMP '{target.Name}' ({target.Host}:{target.Port}).");
    }

    public void RemoveTarget(string id)
    {
        var cfg = GetSettings();
        cfg.SavedTargets.RemoveAll(t => t.Id == id);
        SaveSettings(cfg);
    }

    public void StartLocalSnmpAgentIfEnabled()
    {
        var cfg = GetSettings();
        if (!cfg.EnableBuiltInLocalAgent)
        {
            StopLocalSnmpAgent();
            return;
        }

        lock (_agentLock)
        {
            if (_localAgentRunning && _activeAgentPort == cfg.LocalAgentPort)
            {
                return;
            }

            StopLocalSnmpAgentInternal();

            try
            {
                var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, cfg.LocalAgentPort));
                var cts = new CancellationTokenSource();
                _localAgentUdp = udp;
                _localAgentCts = cts;
                _localAgentRunning = true;
                _activeAgentPort = cfg.LocalAgentPort;
                _localAgentTask = Task.Run(() => RunLocalAgentLoopAsync(udp, cts.Token));
                _logger.LogInformation("Local SNMPv2c MIB-II Agent started on UDP 127.0.0.1:{Port}", cfg.LocalAgentPort);
            }
            catch (Exception ex)
            {
                _localAgentRunning = false;
                _activeAgentPort = 0;
                _logger.LogWarning(ex, "Không mở được Local SNMPv2c Agent trên UDP :{Port}", cfg.LocalAgentPort);
            }
        }
    }

    public void StopLocalSnmpAgent()
    {
        lock (_agentLock)
        {
            StopLocalSnmpAgentInternal();
        }
    }

    private void StopLocalSnmpAgentInternal()
    {
        _localAgentRunning = false;
        _activeAgentPort = 0;
        try { _localAgentCts?.Cancel(); } catch { }
        try { _localAgentUdp?.Close(); } catch { }
        try { _localAgentUdp?.Dispose(); } catch { }
        _localAgentUdp = null;
        _localAgentCts?.Dispose();
        _localAgentCts = null;
        _localAgentTask = null;
    }

    /// <summary>
    /// Kiểm tra nhanh SNMPv2c sysName + sysUpTime phục vụ chu kỳ quét nền 10s của NetworkProbeService.
    /// </summary>
    public async Task<(bool IsReachable, double LatencyMs, string Message)> ProbeQuickSystemAsync(
        string host,
        int port,
        string community,
        int timeoutMs,
        CancellationToken ct = default)
    {
        var sw = Stopwatch.StartNew();
        try
        {
            var vars = await SnmpGetAsync(
                host,
                port <= 0 ? 161 : port,
                string.IsNullOrWhiteSpace(community) ? "public" : community,
                new[] { OidSysName, OidSysUpTime },
                Math.Clamp(timeoutMs, 500, 3000),
                ct);
            sw.Stop();

            var sysName = vars.GetValueOrDefault(OidSysName) ?? host;
            var ticksRaw = vars.GetValueOrDefault(OidSysUpTime) ?? "0";
            uint.TryParse(ticksRaw, out var ticks);
            return (true, sw.Elapsed.TotalMilliseconds, $"SNMPv2c OK ({sysName} • Uptime {FormatTimeTicks(ticks)})");
        }
        catch (Exception ex)
        {
            sw.Stop();
            return (false, sw.Elapsed.TotalMilliseconds, $"SNMPv2c lỗi: {ex.Message}");
        }
    }

    /// <summary>
    /// Truy vấn đầy đủ thông tin hệ thống MIB-II + bảng cổng Switch/Router ifTable (kèm tính băng thông Mbps thực tế).
    /// </summary>
    public async Task<SnmpPollReport> PollDeviceFullAsync(
        string host,
        int port,
        string community,
        string? label = null,
        CancellationToken ct = default)
    {
        var cleanHost = (host ?? string.Empty).Trim();
        var cleanPort = Math.Clamp(port <= 0 ? 161 : port, 1, 65535);
        var cleanComm = string.IsNullOrWhiteSpace(community) ? "public" : community.Trim();
        var report = new SnmpPollReport
        {
            TargetLabel = string.IsNullOrWhiteSpace(label) ? $"{cleanHost}:{cleanPort}" : label,
            Host = cleanHost,
            Port = cleanPort,
            PolledAtVn = VietnamTimeHelper.Format(DateTime.UtcNow)
        };

        if (string.IsNullOrWhiteSpace(cleanHost))
        {
            report.ErrorMessage = "Địa chỉ thiết bị SNMP không được để trống.";
            return report;
        }

        var sw = Stopwatch.StartNew();
        try
        {
            // 1) SNMPv2c GET system MIB-II scalars
            var sysVars = await SnmpGetAsync(
                cleanHost,
                cleanPort,
                cleanComm,
                new[] { OidSysDescr, OidSysUpTime, OidSysName, OidSysLocation },
                timeoutMs: 2000,
                ct);

            report.SysDescr = sysVars.GetValueOrDefault(OidSysDescr) ?? "-";
            report.SysName = sysVars.GetValueOrDefault(OidSysName) ?? cleanHost;
            report.SysLocation = sysVars.GetValueOrDefault(OidSysLocation) ?? "-";
            if (uint.TryParse(sysVars.GetValueOrDefault(OidSysUpTime), out var ticks))
            {
                report.SysUpTimeTicks = ticks;
                report.SysUpTimeFormatted = FormatTimeTicks(ticks);
            }

            // 2) SNMPv2c WALK MIB-II ifTable columns: 2(Descr), 5(Speed), 7(Admin), 8(Oper), 10(InOctets), 14(InErrors), 16(OutOctets), 20(OutErrors)
            var byIfIndex = new Dictionary<int, SnmpInterfaceRow>();
            var columnsToWalk = new[] { 2, 5, 7, 8, 10, 14, 16, 20 };

            foreach (var col in columnsToWalk)
            {
                var colPrefix = $"{OidIfTablePrefix}{col}.";
                var colEntries = await SnmpWalkPrefixAsync(cleanHost, cleanPort, cleanComm, colPrefix.TrimEnd('.'), maxRows: 64, timeoutMs: 1800, ct);

                foreach (var (oid, val) in colEntries)
                {
                    if (!oid.StartsWith(colPrefix, StringComparison.Ordinal)) continue;
                    var tail = oid[colPrefix.Length..];
                    if (!int.TryParse(tail, out var ifIdx) || ifIdx <= 0) continue;

                    if (!byIfIndex.TryGetValue(ifIdx, out var row))
                    {
                        row = new SnmpInterfaceRow { IfIndex = ifIdx, IfDescr = $"Port #{ifIdx}" };
                        byIfIndex[ifIdx] = row;
                    }

                    switch (col)
                    {
                        case 2:
                            row.IfDescr = string.IsNullOrWhiteSpace(val) ? $"Port #{ifIdx}" : val;
                            break;
                        case 5:
                            if (long.TryParse(val, out var spd)) row.SpeedBps = spd;
                            break;
                        case 7:
                            if (int.TryParse(val, out var adm)) row.AdminStatus = adm;
                            break;
                        case 8:
                            if (int.TryParse(val, out var opr)) row.OperStatus = opr;
                            break;
                        case 10:
                            if (ulong.TryParse(val, out var inOct)) row.InOctets = inOct;
                            break;
                        case 14:
                            if (ulong.TryParse(val, out var inErr)) row.InErrors = inErr;
                            break;
                        case 16:
                            if (ulong.TryParse(val, out var outOct)) row.OutOctets = outOct;
                            break;
                        case 20:
                            if (ulong.TryParse(val, out var outErr)) row.OutErrors = outErr;
                            break;
                    }
                }
            }

            // 3) Compute real-time In/Out Mbps from ΔOctets / Δt
            var nowUtc = DateTime.UtcNow;
            foreach (var row in byIfIndex.Values)
            {
                var histKey = $"{cleanHost}:{cleanPort}:{row.IfIndex}";
                if (_octetHistory.TryGetValue(histKey, out var prev))
                {
                    var dt = (nowUtc - prev.TimestampUtc).TotalSeconds;
                    if (dt >= 0.4 && dt <= 900)
                    {
                        var dIn = ComputeCounterDelta(prev.InOctets, row.InOctets);
                        var dOut = ComputeCounterDelta(prev.OutOctets, row.OutOctets);
                        row.RxMbps = Math.Round((dIn * 8.0) / (dt * 1_000_000.0), 3);
                        row.TxMbps = Math.Round((dOut * 8.0) / (dt * 1_000_000.0), 3);

                        if (row.SpeedMbps > 0)
                        {
                            var peakDir = Math.Max(row.RxMbps.Value, row.TxMbps.Value);
                            row.UtilizationPct = Math.Round(Math.Clamp(100.0 * peakDir / row.SpeedMbps, 0, 100), 1);
                        }
                    }
                }

                _octetHistory[histKey] = (nowUtc, row.InOctets, row.OutOctets);
            }

            sw.Stop();
            report.RoundtripMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1);
            report.IsReachable = true;
            report.Interfaces = byIfIndex.Values.OrderBy(i => i.IfIndex).ToList();
            return report;
        }
        catch (Exception ex)
        {
            sw.Stop();
            report.RoundtripMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1);
            report.IsReachable = false;
            report.ErrorMessage = $"Không nhận được phản hồi SNMPv2c từ {cleanHost}:{cleanPort} ({ex.Message}). Kiểm tra dịch vụ SNMP, Community String hoặc tường lửa UDP.";
            return report;
        }
    }

    private static ulong ComputeCounterDelta(ulong prev, ulong curr)
    {
        if (curr >= prev) return curr - prev;
        // Handle standard 32-bit Counter32 wrap-around (RFC 1155)
        if (prev <= uint.MaxValue && curr <= uint.MaxValue)
        {
            return ((ulong)uint.MaxValue - prev) + curr + 1UL;
        }
        return 0UL;
    }

    // =========================================================================
    // ASN.1 BER SNMPv2c CLIENT (GET & GET-NEXT WALK)
    // =========================================================================

    public static async Task<Dictionary<string, string>> SnmpGetAsync(
        string host,
        int port,
        string community,
        IEnumerable<string> oids,
        int timeoutMs,
        CancellationToken ct)
    {
        var addr = await ResolveIpv4Async(host, ct);
        var reqId = Random.Shared.Next(1000, int.MaxValue / 2);
        var packet = BuildSnmpPacket(pduTag: 0xA0, community, reqId, oids.Select(o => (o, (byte[]?)null)).ToList());

        using var udp = new UdpClient(addr.AddressFamily);
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeoutMs);

        await udp.SendAsync(packet, new IPEndPoint(addr, port), cts.Token);
        var resp = await udp.ReceiveAsync(cts.Token);

        var parsed = ParseSnmpPacket(resp.Buffer);
        if (parsed.ErrorStatus != 0)
        {
            throw new InvalidOperationException($"SNMP ErrorStatus={parsed.ErrorStatus}");
        }

        var dict = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var vb in parsed.VarBinds)
        {
            dict[vb.Oid] = vb.DisplayValue;
        }
        return dict;
    }

    public static async Task<List<(string Oid, string Value)>> SnmpWalkPrefixAsync(
        string host,
        int port,
        string community,
        string rootOid,
        int maxRows,
        int timeoutMs,
        CancellationToken ct)
    {
        var addr = await ResolveIpv4Async(host, ct);
        var results = new List<(string Oid, string Value)>();
        var currentOid = rootOid.Trim('.');
        var prefixWithDot = currentOid + ".";

        using var udp = new UdpClient(addr.AddressFamily);
        var endpoint = new IPEndPoint(addr, port);

        for (var step = 0; step < maxRows; step++)
        {
            var reqId = Random.Shared.Next(1000, int.MaxValue / 2);
            var packet = BuildSnmpPacket(pduTag: 0xA1, community, reqId, new List<(string, byte[]?)> { (currentOid, null) });

            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(timeoutMs);

            await udp.SendAsync(packet, endpoint, cts.Token);
            var resp = await udp.ReceiveAsync(cts.Token);
            var parsed = ParseSnmpPacket(resp.Buffer);

            if (parsed.ErrorStatus != 0 || parsed.VarBinds.Count == 0)
            {
                break;
            }

            var vb = parsed.VarBinds[0];
            // 0x82 = endOfMibView in SNMPv2c
            if (vb.ValueTag == 0x82 || !vb.Oid.StartsWith(prefixWithDot, StringComparison.Ordinal))
            {
                break;
            }

            if (string.Equals(vb.Oid, currentOid, StringComparison.Ordinal))
            {
                break;
            }

            results.Add((vb.Oid, vb.DisplayValue));
            currentOid = vb.Oid;
        }

        return results;
    }

    // =========================================================================
    // BUILT-IN LOCAL SNMPv2c AGENT RESPONDER (UDP 127.0.0.1:1161 — REAL WINDOWS NIC MIB-II)
    // =========================================================================

    private async Task RunLocalAgentLoopAsync(UdpClient udp, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var received = await udp.ReceiveAsync(ct);
                if (received.Buffer.Length < 10) continue;

                var req = ParseSnmpPacket(received.Buffer);
                var expectedComm = GetSettings().LocalAgentCommunity;
                if (!string.Equals(req.Community, expectedComm, StringComparison.Ordinal))
                {
                    continue;
                }

                if (req.PduTag is not (0xA0 or 0xA1)) // Only GetRequest (0xA0) and GetNextRequest (0xA1)
                {
                    continue;
                }

                var mib = BuildLiveHostMibTree();
                var respVarBinds = new List<(string Oid, byte[]? EncodedValue)>();

                foreach (var vb in req.VarBinds)
                {
                    if (req.PduTag == 0xA0) // GetRequest
                    {
                        var match = mib.FirstOrDefault(m => string.Equals(m.Oid, vb.Oid, StringComparison.Ordinal));
                        respVarBinds.Add(match.EncodedValue != null
                            ? (match.Oid, match.EncodedValue)
                            : (vb.Oid, new byte[] { 0x80, 0x00 })); // noSuchObject
                    }
                    else // GetNextRequest (0xA1)
                    {
                        var next = mib.FirstOrDefault(m => CompareOids(m.Oid, vb.Oid) > 0);
                        respVarBinds.Add(next.EncodedValue != null
                            ? (next.Oid, next.EncodedValue)
                            : (vb.Oid, new byte[] { 0x82, 0x00 })); // endOfMibView
                    }
                }

                var respBytes = BuildSnmpPacket(0xA2, req.Community, req.RequestId, respVarBinds);
                await udp.SendAsync(respBytes, received.RemoteEndPoint, ct);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch
            {
                await Task.Delay(50, ct);
            }
        }
    }

    private static List<(string Oid, byte[] EncodedValue)> BuildLiveHostMibTree()
    {
        var entries = new List<(string Oid, byte[] EncodedValue)>();
        var upTimeHundredths = (uint)Math.Min(uint.MaxValue, (ulong)(Environment.TickCount64 / 10));

        entries.Add((OidSysDescr, BerOctetString($"SchoolNetMonitor Campus Sensor ({Environment.OSVersion.VersionString})")));
        entries.Add((OidSysUpTime, BerUnsigned32(0x43, upTimeHundredths))); // TimeTicks
        entries.Add((OidSysName, BerOctetString(Environment.MachineName)));
        entries.Add((OidSysLocation, BerOctetString("Toa A - Trung tam Giam sat Mang Truong (VLAN 10)")));

        var nics = NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.NetworkInterfaceType != NetworkInterfaceType.Loopback)
            .Take(20)
            .ToList();

        entries.Add(("1.3.6.1.2.1.2.1.0", BerInteger(nics.Count)));

        for (var i = 0; i < nics.Count; i++)
        {
            var idx = i + 1;
            var nic = nics[i];
            long speed = 0;
            ulong inOct = 0, outOct = 0, inErr = 0, outErr = 0;
            try
            {
                speed = nic.Speed > 0 ? Math.Min(nic.Speed, uint.MaxValue) : 0;
                var st = nic.GetIPStatistics();
                inOct = (ulong)Math.Max(0, st.BytesReceived);
                outOct = (ulong)Math.Max(0, st.BytesSent);
                inErr = (ulong)Math.Max(0, st.IncomingPacketsWithErrors);
                outErr = (ulong)Math.Max(0, st.OutgoingPacketsWithErrors);
            }
            catch { }

            var oper = nic.OperationalStatus == OperationalStatus.Up ? 1 : 2;
            entries.Add(($"{OidIfTablePrefix}2.{idx}", BerOctetString($"{nic.Name} ({nic.Description})")));
            entries.Add(($"{OidIfTablePrefix}5.{idx}", BerUnsigned32(0x42, (uint)Math.Clamp(speed, 0, uint.MaxValue)))); // Gauge32
            entries.Add(($"{OidIfTablePrefix}7.{idx}", BerInteger(1)));
            entries.Add(($"{OidIfTablePrefix}8.{idx}", BerInteger(oper)));
            entries.Add(($"{OidIfTablePrefix}10.{idx}", BerUnsigned32(0x41, (uint)(inOct & 0xFFFFFFFFUL)))); // Counter32
            entries.Add(($"{OidIfTablePrefix}14.{idx}", BerUnsigned32(0x41, (uint)(inErr & 0xFFFFFFFFUL))));
            entries.Add(($"{OidIfTablePrefix}16.{idx}", BerUnsigned32(0x41, (uint)(outOct & 0xFFFFFFFFUL))));
            entries.Add(($"{OidIfTablePrefix}20.{idx}", BerUnsigned32(0x41, (uint)(outErr & 0xFFFFFFFFUL))));
        }

        entries.Sort((a, b) => CompareOids(a.Oid, b.Oid));
        return entries;
    }

    // =========================================================================
    // LOW-LEVEL BER ENCODING / DECODING HELPERS
    // =========================================================================

    private sealed record SnmpVarBind(string Oid, byte ValueTag, string DisplayValue);
    private sealed record ParsedSnmpMessage(string Community, byte PduTag, int RequestId, int ErrorStatus, List<SnmpVarBind> VarBinds);

    private static byte[] BuildSnmpPacket(byte pduTag, string community, int requestId, List<(string Oid, byte[]? ValueBytes)> varBinds)
    {
        var vbElements = new List<byte[]>();
        foreach (var (oid, valBytes) in varBinds)
        {
            var oidEncoded = BerOid(oid);
            var valEncoded = valBytes ?? new byte[] { 0x05, 0x00 }; // NULL
            vbElements.Add(BerSequence(0x30, Combine(oidEncoded, valEncoded)));
        }

        var varBindList = BerSequence(0x30, Combine(vbElements.ToArray()));
        var pduBody = Combine(
            BerInteger(requestId),
            BerInteger(0), // error-status
            BerInteger(0), // error-index
            varBindList);
        var pdu = BerSequence(pduTag, pduBody);

        // version = 1 means SNMPv2c
        var msgBody = Combine(
            BerInteger(1),
            BerOctetString(community),
            pdu);
        return BerSequence(0x30, msgBody);
    }

    private static ParsedSnmpMessage ParseSnmpPacket(byte[] buffer)
    {
        var offset = 0;
        ExpectTag(buffer, ref offset, 0x30);
        _ = ReadLength(buffer, ref offset);

        // version
        _ = ReadInteger(buffer, ref offset);
        // community
        var community = ReadOctetString(buffer, ref offset);
        // PDU
        var pduTag = buffer[offset++];
        _ = ReadLength(buffer, ref offset);

        var reqId = (int)ReadInteger(buffer, ref offset);
        var errStatus = (int)ReadInteger(buffer, ref offset);
        _ = ReadInteger(buffer, ref offset); // error-index

        ExpectTag(buffer, ref offset, 0x30); // VarBindList
        var vblLen = ReadLength(buffer, ref offset);
        var vblEnd = offset + vblLen;

        var list = new List<SnmpVarBind>();
        while (offset < vblEnd && offset < buffer.Length)
        {
            ExpectTag(buffer, ref offset, 0x30);
            var vbLen = ReadLength(buffer, ref offset);
            var vbEnd = offset + vbLen;

            var oid = ReadOid(buffer, ref offset);
            var valTag = buffer[offset++];
            var valLen = ReadLength(buffer, ref offset);
            var valStr = DecodeValueAsString(valTag, buffer, offset, valLen);
            offset = vbEnd;

            list.Add(new SnmpVarBind(oid, valTag, valStr));
        }

        return new ParsedSnmpMessage(community, pduTag, reqId, errStatus, list);
    }

    private static string DecodeValueAsString(byte tag, byte[] buf, int offset, int len)
    {
        if (len <= 0 || offset + len > buf.Length) return string.Empty;

        switch (tag)
        {
            case 0x02: // INTEGER
            {
                long val = (buf[offset] & 0x80) != 0 ? -1 : 0;
                for (var i = 0; i < len; i++) val = (val << 8) | buf[offset + i];
                return val.ToString();
            }
            case 0x41: // Counter32
            case 0x42: // Gauge32
            case 0x43: // TimeTicks
            case 0x46: // Counter64
            {
                ulong uval = 0;
                for (var i = 0; i < len; i++) uval = (uval << 8) | buf[offset + i];
                return uval.ToString();
            }
            case 0x04: // OCTET STRING
            {
                var slice = new ReadOnlySpan<byte>(buf, offset, len);
                var printable = true;
                foreach (var b in slice)
                {
                    if (b < 9 || (b > 13 && b < 32)) { printable = false; break; }
                }
                return printable
                    ? Encoding.UTF8.GetString(slice).Trim('\0', '\r', '\n')
                    : string.Join("-", slice.ToArray().Select(b => b.ToString("X2")));
            }
            case 0x06: // OID
            {
                var tempOff = offset - 1;
                // Reconstruct directly
                return DecodeOidPayload(buf, offset, len);
            }
            case 0x40: // IpAddress
                return len == 4 ? $"{buf[offset]}.{buf[offset + 1]}.{buf[offset + 2]}.{buf[offset + 3]}" : string.Empty;
            default:
                return string.Empty;
        }
    }

    private static byte[] BerSequence(byte tag, byte[] content)
    {
        var lenBytes = EncodeLength(content.Length);
        var res = new byte[1 + lenBytes.Length + content.Length];
        res[0] = tag;
        Buffer.BlockCopy(lenBytes, 0, res, 1, lenBytes.Length);
        Buffer.BlockCopy(content, 0, res, 1 + lenBytes.Length, content.Length);
        return res;
    }

    private static byte[] BerInteger(long value)
    {
        var bytes = new List<byte>();
        var v = value;
        do
        {
            bytes.Insert(0, (byte)(v & 0xFF));
            v >>= 8;
        } while ((v != 0 && v != -1) || (v == 0 && (bytes[0] & 0x80) != 0) || (v == -1 && (bytes[0] & 0x80) == 0));

        return BerSequence(0x02, bytes.ToArray());
    }

    private static byte[] BerUnsigned32(byte tag, uint value)
    {
        var bytes = new List<byte>();
        var v = value;
        do
        {
            bytes.Insert(0, (byte)(v & 0xFF));
            v >>= 8;
        } while (v != 0);

        if ((bytes[0] & 0x80) != 0)
        {
            bytes.Insert(0, 0x00);
        }

        return BerSequence(tag, bytes.ToArray());
    }

    private static byte[] BerOctetString(string s) => BerSequence(0x04, Encoding.UTF8.GetBytes(s ?? string.Empty));

    private static byte[] BerOid(string oid)
    {
        var parts = oid.Trim('.').Split('.', StringSplitOptions.RemoveEmptyEntries).Select(uint.Parse).ToArray();
        if (parts.Length < 2) throw new ArgumentException("Invalid OID", nameof(oid));

        var payload = new List<byte> { (byte)(parts[0] * 40 + parts[1]) };
        for (var i = 2; i < parts.Length; i++)
        {
            var arc = parts[i];
            var stack = new Stack<byte>();
            stack.Push((byte)(arc & 0x7F));
            arc >>= 7;
            while (arc > 0)
            {
                stack.Push((byte)((arc & 0x7F) | 0x80));
                arc >>= 7;
            }
            payload.AddRange(stack);
        }

        return BerSequence(0x06, payload.ToArray());
    }

    private static byte[] EncodeLength(int len)
    {
        if (len < 128) return new[] { (byte)len };
        var stack = new Stack<byte>();
        var v = len;
        while (v > 0)
        {
            stack.Push((byte)(v & 0xFF));
            v >>= 8;
        }
        var res = new byte[1 + stack.Count];
        res[0] = (byte)(0x80 | stack.Count);
        var idx = 1;
        foreach (var b in stack) res[idx++] = b;
        return res;
    }

    private static void ExpectTag(byte[] buf, ref int offset, byte expected)
    {
        if (offset >= buf.Length || buf[offset] != expected)
        {
            throw new InvalidOperationException($"ASN.1 tag không hợp lệ (cần 0x{expected:X2}).");
        }
        offset++;
    }

    private static int ReadLength(byte[] buf, ref int offset)
    {
        var first = buf[offset++];
        if ((first & 0x80) == 0) return first;
        var numBytes = first & 0x7F;
        var len = 0;
        for (var i = 0; i < numBytes; i++)
        {
            len = (len << 8) | buf[offset++];
        }
        return len;
    }

    private static long ReadInteger(byte[] buf, ref int offset)
    {
        ExpectTag(buf, ref offset, 0x02);
        var len = ReadLength(buf, ref offset);
        long val = (buf[offset] & 0x80) != 0 ? -1 : 0;
        for (var i = 0; i < len; i++) val = (val << 8) | buf[offset++];
        return val;
    }

    private static string ReadOctetString(byte[] buf, ref int offset)
    {
        ExpectTag(buf, ref offset, 0x04);
        var len = ReadLength(buf, ref offset);
        var str = Encoding.UTF8.GetString(buf, offset, len);
        offset += len;
        return str;
    }

    private static string ReadOid(byte[] buf, ref int offset)
    {
        ExpectTag(buf, ref offset, 0x06);
        var len = ReadLength(buf, ref offset);
        var oid = DecodeOidPayload(buf, offset, len);
        offset += len;
        return oid;
    }

    private static string DecodeOidPayload(byte[] buf, int offset, int len)
    {
        if (len <= 0) return string.Empty;
        var first = buf[offset];
        var sb = new StringBuilder();
        sb.Append(first / 40).Append('.').Append(first % 40);

        uint arc = 0;
        for (var i = 1; i < len; i++)
        {
            var b = buf[offset + i];
            arc = (arc << 7) | (uint)(b & 0x7F);
            if ((b & 0x80) == 0)
            {
                sb.Append('.').Append(arc);
                arc = 0;
            }
        }
        return sb.ToString();
    }

    private static int CompareOids(string a, string b)
    {
        var pa = a.Split('.', StringSplitOptions.RemoveEmptyEntries);
        var pb = b.Split('.', StringSplitOptions.RemoveEmptyEntries);
        var n = Math.Min(pa.Length, pb.Length);
        for (var i = 0; i < n; i++)
        {
            if (uint.TryParse(pa[i], out var ua) && uint.TryParse(pb[i], out var ub))
            {
                if (ua != ub) return ua.CompareTo(ub);
            }
        }
        return pa.Length.CompareTo(pb.Length);
    }

    private static byte[] Combine(params byte[][] arrays)
    {
        var total = arrays.Sum(a => a.Length);
        var res = new byte[total];
        var pos = 0;
        foreach (var a in arrays)
        {
            Buffer.BlockCopy(a, 0, res, pos, a.Length);
            pos += a.Length;
        }
        return res;
    }

    private static async Task<IPAddress> ResolveIpv4Async(string host, CancellationToken ct)
    {
        if (IPAddress.TryParse(host, out var ip)) return ip;
        var addrs = await Dns.GetHostAddressesAsync(host, AddressFamily.InterNetwork, ct);
        return addrs.FirstOrDefault() ?? throw new InvalidOperationException($"Không phân giải được IPv4 cho {host}");
    }

    public static string FormatTimeTicks(uint hundredths)
    {
        var ts = TimeSpan.FromSeconds(hundredths / 100.0);
        if (ts.TotalDays >= 1) return $"{(int)ts.TotalDays} ngày {ts.Hours}h {ts.Minutes}p";
        if (ts.TotalHours >= 1) return $"{(int)ts.TotalHours}h {ts.Minutes}p {ts.Seconds}s";
        return $"{ts.Minutes}p {ts.Seconds}s";
    }

    private void EnsureDefaultSettings()
    {
        lock (_fileLock)
        {
            if (!File.Exists(_settingsPath))
            {
                var def = CreateDefaultSettings();
                File.WriteAllText(_settingsPath, JsonSerializer.Serialize(def, JsonOptions), Encoding.UTF8);
            }
        }
    }

    private static SnmpMonitorSettings CreateDefaultSettings() => new()
    {
        EnableBuiltInLocalAgent = true,
        LocalAgentPort = 1161,
        LocalAgentCommunity = "public",
        SavedTargets = new List<SnmpTargetProfile>
        {
            new()
            {
                Name = "Trạm SNMP Nội bộ (Dữ liệu Card mạng Thật)",
                Host = "127.0.0.1",
                Port = 1161,
                Community = "public",
                BuildingLocation = "Tòa A - Phòng Trực SOC",
                VlanId = 10
            }
        }
    };

    public void Dispose()
    {
        StopLocalSnmpAgent();
    }
}

public class SnmpAgentHostedService : IHostedService
{
    private readonly SnmpMonitorService _snmpService;

    public SnmpAgentHostedService(SnmpMonitorService snmpService)
    {
        _snmpService = snmpService;
    }

    public Task StartAsync(CancellationToken cancellationToken)
    {
        _snmpService.StartLocalSnmpAgentIfEnabled();
        return Task.CompletedTask;
    }

    public Task StopAsync(CancellationToken cancellationToken)
    {
        _snmpService.StopLocalSnmpAgent();
        return Task.CompletedTask;
    }
}
