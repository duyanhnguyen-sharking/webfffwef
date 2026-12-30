using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using SchoolNetMonitor.Web.Models;

namespace SchoolNetMonitor.Web.Services;

public class PacketAnalyzerService
{
    private const int MaxPacketsPerAnalysis = 100_000;
    private const int MaxSinglePacketBytes = 262_144;
    private const int MaxSamplePacketsReturned = 500;
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(80);

    private static readonly Regex HttpAttackRegex = new(
        @"(?:\bunion\s+(?:all\s+)?select\b|(?:'|%27)\s*(?:or|and)\s+[\w'""]+\s*=\s*[\w'""]+|<\s*script\b|\.\./\.\.|/etc/passwd|\$\{\s*jndi:)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly HashSet<int> RiskyCleartextPorts = new() { 21, 23, 445, 1433, 3306, 3389 };

    private readonly string _capturesDirectory;
    private readonly ConcurrentDictionary<string, PacketAnalysisReport> _reportCache = new();
    private readonly ConcurrentQueue<string> _reportOrder = new();

    private sealed record RawCapturedFrame(DateTime? TimestampUtc, int OriginalLength, uint LinkType, byte[] Data);

    private sealed class PcapNgInterface
    {
        public uint LinkType { get; init; } = 1;
        public double TickSeconds { get; set; } = 1e-6;
    }

    public PacketAnalyzerService(IWebHostEnvironment env)
    {
        _capturesDirectory = Path.Combine(env.ContentRootPath, "App_Data", "captures");
        Directory.CreateDirectory(_capturesDirectory);
    }

    public string CapturesDirectory => _capturesDirectory;

    public List<DiscoveredCaptureFile> DiscoverLocalCaptureFiles()
    {
        var results = new List<DiscoveredCaptureFile>();
        try
        {
            if (!Directory.Exists(_capturesDirectory))
            {
                return results;
            }

            var exts = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { ".pcap", ".pcapng", ".cap" };
            var files = Directory.EnumerateFiles(_capturesDirectory, "*", SearchOption.TopDirectoryOnly)
                .Where(f => exts.Contains(Path.GetExtension(f)))
                .Select(f => new FileInfo(f))
                .OrderByDescending(f => f.LastWriteTimeUtc)
                .Take(15);

            foreach (var f in files)
            {
                results.Add(new DiscoveredCaptureFile
                {
                    Label = f.Name,
                    FilePath = f.FullName,
                    SizeBytes = f.Length,
                    LastModifiedVn = VietnamTimeHelper.Format(f.LastWriteTimeUtc)
                });
            }
        }
        catch
        {
            // Ignore folder errors gracefully.
        }

        return results;
    }

    public List<LiveCaptureAdapterOption> GetCaptureAdapters()
    {
        var list = new List<LiveCaptureAdapterOption>();
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up
                    || nic.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                {
                    continue;
                }

                var props = nic.GetIPProperties();
                foreach (var uni in props.UnicastAddresses)
                {
                    if (uni.Address.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(uni.Address))
                    {
                        list.Add(new LiveCaptureAdapterOption
                        {
                            Name = nic.Name,
                            IpAddress = uni.Address.ToString(),
                            Description = $"{nic.Name} ({uni.Address}) — {nic.Description}"
                        });
                    }
                }
            }
        }
        catch
        {
            // Ignore adapter enumeration failure cleanly.
        }

        return list;
    }

    public async Task<PacketAnalysisReport> AnalyzeLocalFileAsync(string filePath, CancellationToken ct = default)
    {
        var normalized = (filePath ?? string.Empty).Trim().Trim('"');
        if (string.IsNullOrWhiteSpace(normalized))
        {
            return CreateErrorReport("Đường dẫn trống", "Vui lòng chọn hoặc nhập đường dẫn tệp .pcap / .pcapng hợp lệ.");
        }

        if (!File.Exists(normalized))
        {
            return CreateErrorReport(normalized, $"Không tìm thấy tệp gói tin tại: {normalized}");
        }

        try
        {
            using var fs = new FileStream(normalized, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            return await AnalyzeStreamAsync(fs, normalized, ct);
        }
        catch (Exception ex)
        {
            return CreateErrorReport(normalized, $"Không thể đọc tệp gói tin: {ex.Message}");
        }
    }

    public async Task<PacketAnalysisReport> AnalyzeUploadedFileAsync(Stream stream, string fileName, CancellationToken ct = default)
    {
        var safeName = Path.GetFileName(fileName ?? "capture.pcap");
        if (stream == null)
        {
            return CreateErrorReport(safeName, "Không nhận được dữ liệu tệp tải lên.");
        }

        try
        {
            return await AnalyzeStreamAsync(stream, $"Upload: {safeName}", ct);
        }
        catch (Exception ex)
        {
            return CreateErrorReport(safeName, $"Lỗi phân tích tệp gói tin: {ex.Message}");
        }
    }

    public async Task<PacketAnalysisReport> CaptureLiveWindowsPacketsAsync(
        string adapterIp,
        int durationSeconds,
        bool saveToPcap,
        CancellationToken ct = default)
    {
        if (!OperatingSystem.IsWindows())
        {
            return CreateErrorReport("Bắt gói tin trực tiếp", "Chức năng mở Raw Socket SIO_RCVALL chỉ hỗ trợ trên hệ điều hành Windows.");
        }

        if (!IPAddress.TryParse((adapterIp ?? string.Empty).Trim(), out var ip)
            || ip.AddressFamily != AddressFamily.InterNetwork)
        {
            return CreateErrorReport("Bắt gói tin trực tiếp", "Vui lòng chọn địa chỉ IPv4 của card mạng đang hoạt động.");
        }

        var seconds = Math.Clamp(durationSeconds, 2, 15);
        var frames = new List<RawCapturedFrame>();
        var sw = Stopwatch.StartNew();

        try
        {
            using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Raw, ProtocolType.IP);
            socket.Bind(new IPEndPoint(ip, 0));
            socket.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.HeaderIncluded, true);
            socket.ReceiveBufferSize = 1024 * 1024;

            var inOption = BitConverter.GetBytes(1);
            var outOption = BitConverter.GetBytes(1);
            socket.IOControl(IOControlCode.ReceiveAll, inOption, outOption);

            var buffer = new byte[65535];
            var endAt = DateTime.UtcNow.AddSeconds(seconds);

            while (DateTime.UtcNow < endAt && frames.Count < 5_000 && !ct.IsCancellationRequested)
            {
                if (!socket.Poll(100_000, SelectMode.SelectRead))
                {
                    continue;
                }

                var received = await socket.ReceiveAsync(buffer, SocketFlags.None, ct);
                if (received <= 0)
                {
                    continue;
                }

                var packetCopy = new byte[received];
                Buffer.BlockCopy(buffer, 0, packetCopy, 0, received);
                // LinkType 101 = Raw IP (starts straight at L3 IPv4 header)
                frames.Add(new RawCapturedFrame(DateTime.UtcNow, received, 101, packetCopy));
            }
        }
        catch (SocketException sex) when (sex.SocketErrorCode == SocketError.AccessDenied)
        {
            return CreateErrorReport(
                $"Live Capture ({ip})",
                "Windows từ chối mở Raw Socket vì Visual Studio / ứng dụng chưa chạy dưới quyền Administrator. Để bắt gói tin trực tiếp không cần tải Wireshark, hãy mở Visual Studio bằng 'Run as administrator'; hoặc giữ nguyên quyền thường và nạp tệp .pcap / .pcapng xuất từ Wireshark ở Tab 1.");
        }
        catch (Exception ex)
        {
            return CreateErrorReport($"Live Capture ({ip})", $"Lỗi bắt gói tin trên card mạng {ip}: {ex.Message}");
        }

        if (frames.Count == 0)
        {
            return CreateErrorReport($"Live Capture ({ip})", $"Không ghi nhận gói tin IPv4 nào trên card {ip} trong {seconds} giây.");
        }

        string? savedPath = null;
        if (saveToPcap)
        {
            savedPath = SaveFramesAsClassicPcap(frames, linkType: 101);
        }

        var report = AnalyzeDecodedFrames(
            frames,
            sourceLabel: $"Live NIC {ip} ({seconds}s)",
            captureFormat: "Windows Raw IPv4 Capture (LinkType 101)",
            sw);
        report.SavedCapturePath = savedPath;
        return report;
    }

    public PacketAnalysisReport? GetCachedReport(string? reportId)
    {
        if (string.IsNullOrWhiteSpace(reportId))
        {
            return null;
        }

        return _reportCache.TryGetValue(reportId, out var report) ? report : null;
    }

    public byte[] BuildCsvReportBytes(PacketAnalysisReport report)
    {
        var sb = new StringBuilder();
        sb.AppendLine("Type,SeverityOrProto,Source,Destination,DomainOrSni,PacketCountOrEvidence,Recommendation");

        foreach (var f in report.Findings)
        {
            sb.AppendLine(string.Join(",",
                CsvCell($"ALERT:{f.RuleId}"),
                CsvCell(f.Severity),
                CsvCell(f.SourceIp),
                CsvCell(f.TargetInfo),
                CsvCell(f.Title),
                CsvCell(f.Evidence),
                CsvCell(f.Recommendation)));
        }

        foreach (var flow in report.TopFlows)
        {
            var src = flow.SrcPort.HasValue ? $"{flow.SrcIp}:{flow.SrcPort}" : flow.SrcIp;
            var dst = flow.DstPort.HasValue ? $"{flow.DstIp}:{flow.DstPort}" : flow.DstIp;
            sb.AppendLine(string.Join(",",
                CsvCell("FLOW"),
                CsvCell(string.IsNullOrEmpty(flow.AppProtocol) ? flow.Protocol : $"{flow.Protocol}/{flow.AppProtocol}"),
                CsvCell(src),
                CsvCell(dst),
                CsvCell(flow.DomainOrSni),
                CsvCell($"{flow.PacketCount} pkts / {flow.TotalBytes} bytes"),
                CsvCell(flow.FlagsObserved)));
        }

        var preamble = Encoding.UTF8.GetPreamble();
        var body = Encoding.UTF8.GetBytes(sb.ToString());
        var result = new byte[preamble.Length + body.Length];
        Buffer.BlockCopy(preamble, 0, result, 0, preamble.Length);
        Buffer.BlockCopy(body, 0, result, preamble.Length, body.Length);
        return result;
    }

    private async Task<PacketAnalysisReport> AnalyzeStreamAsync(Stream stream, string sourceLabel, CancellationToken ct)
    {
        var sw = Stopwatch.StartNew();
        using var reader = new BinaryReader(stream, Encoding.UTF8, leaveOpen: true);

        var magicBytes = await ReadExactBytesAsync(stream, 4, ct);
        if (magicBytes == null)
        {
            return CreateErrorReport(sourceLabel, "Tệp quá nhỏ hoặc trống (ít hơn 4 byte header).");
        }

        var magicLe = BinaryPrimitives.ReadUInt32LittleEndian(magicBytes);
        List<RawCapturedFrame> frames;
        string captureFormat;

        if (magicLe == 0x0A0D0D0A)
        {
            captureFormat = "Wireshark PCAPNG (.pcapng)";
            frames = await ParsePcapNgAsync(stream, ct);
        }
        else if (magicLe is 0xA1B2C3D4 or 0xD4C3B2A1 or 0xA1B23C4D or 0x4D3CB2A1)
        {
            var littleEndian = magicLe is 0xA1B2C3D4 or 0xA1B23C4D;
            var nanoseconds = magicLe is 0xA1B23C4D or 0x4D3CB2A1;
            captureFormat = nanoseconds ? "Libpcap Classic Nanosecond (.pcap)" : "Libpcap Classic (.pcap)";
            frames = await ParseClassicPcapAsync(stream, littleEndian, nanoseconds, ct);
        }
        else
        {
            return CreateErrorReport(
                sourceLabel,
                $"Định dạng tệp không hợp lệ (Magic: 0x{magicLe:X8}). Hỗ trợ tệp .pcap (libpcap) và .pcapng (Wireshark).");
        }

        if (frames.Count == 0)
        {
            return CreateErrorReport(sourceLabel, "Không đọc được gói tin nào từ tệp (tệp có thể rỗng hoặc chưa có gói tin).");
        }

        return AnalyzeDecodedFrames(frames, sourceLabel, captureFormat, sw);
    }

    private static async Task<List<RawCapturedFrame>> ParseClassicPcapAsync(
        Stream stream,
        bool littleEndian,
        bool nanoseconds,
        CancellationToken ct)
    {
        var frames = new List<RawCapturedFrame>();
        var restGlobal = await ReadExactBytesAsync(stream, 20, ct);
        if (restGlobal == null)
        {
            return frames;
        }

        // Network link type is bytes [16..20] of the remaining 20-byte global header
        var linkType = ReadU32(restGlobal.AsSpan(16, 4), littleEndian);
        var hdrBuf = new byte[16];

        while (frames.Count < MaxPacketsPerAnalysis)
        {
            ct.ThrowIfCancellationRequested();
            var hdr = await ReadExactBytesAsync(stream, hdrBuf, 16, ct);
            if (!hdr)
            {
                break;
            }

            var tsSec = ReadU32(hdrBuf.AsSpan(0, 4), littleEndian);
            var tsSub = ReadU32(hdrBuf.AsSpan(4, 4), littleEndian);
            var inclLen = ReadU32(hdrBuf.AsSpan(8, 4), littleEndian);
            var origLen = ReadU32(hdrBuf.AsSpan(12, 4), littleEndian);

            if (inclLen == 0 || inclLen > MaxSinglePacketBytes)
            {
                break;
            }

            var pktData = await ReadExactBytesAsync(stream, (int)inclLen, ct);
            if (pktData == null)
            {
                break;
            }

            var subSeconds = nanoseconds ? tsSub / 1_000_000_000.0 : tsSub / 1_000_000.0;
            var tsUtc = SafeUnixTimestamp(tsSec + subSeconds);
            frames.Add(new RawCapturedFrame(tsUtc, (int)origLen, linkType, pktData));
        }

        return frames;
    }

    private static async Task<List<RawCapturedFrame>> ParsePcapNgAsync(Stream stream, CancellationToken ct)
    {
        var frames = new List<RawCapturedFrame>();
        var interfaces = new List<PcapNgInterface>();

        // First 4 bytes (0x0A0D0D0A) of the initial Section Header Block were already consumed.
        var firstBlock = true;
        var littleEndian = true;

        while (frames.Count < MaxPacketsPerAnalysis)
        {
            ct.ThrowIfCancellationRequested();
            uint blockType;
            uint totalLen;

            if (firstBlock)
            {
                firstBlock = false;
                blockType = 0x0A0D0D0A;
                var shbPeek = await ReadExactBytesAsync(stream, 8, ct);
                if (shbPeek == null)
                {
                    break;
                }

                // ByteOrderMagic sits at bytes [4..8] of shbPeek
                var bomLe = BinaryPrimitives.ReadUInt32LittleEndian(shbPeek.AsSpan(4, 4));
                var bomBe = BinaryPrimitives.ReadUInt32BigEndian(shbPeek.AsSpan(4, 4));
                littleEndian = bomLe == 0x1A2B3C4D || bomBe != 0x1A2B3C4D;
                totalLen = ReadU32(shbPeek.AsSpan(0, 4), littleEndian);

                if (totalLen < 28 || totalLen > 16 * 1024 * 1024)
                {
                    break;
                }

                // Consume remaining SHB bytes (already consumed 12 bytes: type + len + byteOrderMagic)
                var rem = (int)totalLen - 12;
                if (await ReadExactBytesAsync(stream, rem, ct) == null)
                {
                    break;
                }

                interfaces.Clear();
                continue;
            }

            var blockHdr = await ReadExactBytesAsync(stream, 8, ct);
            if (blockHdr == null)
            {
                break;
            }

            // Detect new SHB even if endianness changes between sections
            var rawTypeLe = BinaryPrimitives.ReadUInt32LittleEndian(blockHdr.AsSpan(0, 4));
            if (rawTypeLe == 0x0A0D0D0A)
            {
                var bomBytes = await ReadExactBytesAsync(stream, 4, ct);
                if (bomBytes == null)
                {
                    break;
                }

                var bomLe = BinaryPrimitives.ReadUInt32LittleEndian(bomBytes);
                littleEndian = bomLe == 0x1A2B3C4D;
                totalLen = ReadU32(blockHdr.AsSpan(4, 4), littleEndian);
                if (totalLen < 28 || totalLen > 16 * 1024 * 1024)
                {
                    break;
                }

                if (await ReadExactBytesAsync(stream, (int)totalLen - 12, ct) == null)
                {
                    break;
                }

                interfaces.Clear();
                continue;
            }

            blockType = ReadU32(blockHdr.AsSpan(0, 4), littleEndian);
            totalLen = ReadU32(blockHdr.AsSpan(4, 4), littleEndian);
            if (totalLen < 12 || totalLen > 16 * 1024 * 1024)
            {
                break;
            }

            var bodyPlusTrailerLen = (int)totalLen - 8;
            var blockData = await ReadExactBytesAsync(stream, bodyPlusTrailerLen, ct);
            if (blockData == null || blockData.Length < 4)
            {
                break;
            }

            ParsePcapNgBlock(blockType, littleEndian, blockData, interfaces, frames);
        }

        return frames;
    }

    private static void ParsePcapNgBlock(
        uint blockType,
        bool littleEndian,
        byte[] blockData,
        List<PcapNgInterface> interfaces,
        List<RawCapturedFrame> frames)
    {
        var body = blockData.AsSpan(0, blockData.Length - 4);
        switch (blockType)
        {
            case 0x00000001: // Interface Description Block (IDB)
                if (body.Length >= 8)
                {
                    var linkType = ReadU16(body[..2], littleEndian);
                    var tickSeconds = ParseIdbTimestampResolution(body[8..], littleEndian);
                    interfaces.Add(new PcapNgInterface
                    {
                        LinkType = linkType,
                        TickSeconds = tickSeconds
                    });
                }
                break;

            case 0x00000006: // Enhanced Packet Block (EPB)
                if (body.Length >= 20)
                {
                    var ifaceId = ReadU32(body[..4], littleEndian);
                    var tsHigh = ReadU32(body.Slice(4, 4), littleEndian);
                    var tsLow = ReadU32(body.Slice(8, 4), littleEndian);
                    var capLen = ReadU32(body.Slice(12, 4), littleEndian);
                    var origLen = ReadU32(body.Slice(16, 4), littleEndian);

                    if (capLen > 0 && capLen <= MaxSinglePacketBytes && 20 + (int)capLen <= body.Length)
                    {
                        var iface = ifaceId < interfaces.Count
                            ? interfaces[(int)ifaceId]
                            : new PcapNgInterface();
                        var ticks = ((ulong)tsHigh << 32) | tsLow;
                        var tsUtc = SafeUnixTimestamp(ticks * iface.TickSeconds);
                        var pktData = body.Slice(20, (int)capLen).ToArray();
                        frames.Add(new RawCapturedFrame(tsUtc, (int)origLen, iface.LinkType, pktData));
                    }
                }
                break;

            case 0x00000003: // Simple Packet Block (SPB)
                if (body.Length > 4)
                {
                    var origLen = ReadU32(body[..4], littleEndian);
                    var capLen = Math.Min((int)origLen, body.Length - 4);
                    if (capLen > 0 && capLen <= MaxSinglePacketBytes)
                    {
                        var linkType = interfaces.Count > 0 ? interfaces[0].LinkType : 1u;
                        var pktData = body.Slice(4, capLen).ToArray();
                        frames.Add(new RawCapturedFrame(null, (int)origLen, linkType, pktData));
                    }
                }
                break;
        }
    }

    private static double ParseIdbTimestampResolution(ReadOnlySpan<byte> options, bool littleEndian)
    {
        var pos = 0;
        while (pos + 4 <= options.Length)
        {
            var optCode = ReadU16(options.Slice(pos, 2), littleEndian);
            var optLen = ReadU16(options.Slice(pos + 2, 2), littleEndian);
            pos += 4;
            if (optCode == 0)
            {
                break;
            }

            if (pos + optLen > options.Length)
            {
                break;
            }

            if (optCode == 9 && optLen >= 1)
            {
                var val = options[pos];
                if ((val & 0x80) == 0)
                {
                    return Math.Pow(10, -val);
                }
                return Math.Pow(2, -(val & 0x7F));
            }

            var padded = (optLen + 3) & ~3;
            pos += padded;
        }

        return 1e-6;
    }

    private PacketAnalysisReport AnalyzeDecodedFrames(
        List<RawCapturedFrame> frames,
        string sourceLabel,
        string captureFormat,
        Stopwatch sw)
    {
        var report = new PacketAnalysisReport
        {
            SourceLabel = sourceLabel,
            CaptureFormat = captureFormat,
            AnalyzedAtVn = VietnamTimeHelper.Format(DateTime.UtcNow)
        };

        DateTime? firstTs = null;
        DateTime? lastTs = null;
        long totalBytes = 0;

        var protoAcc = new Dictionary<string, (int Count, long Bytes)>(StringComparer.OrdinalIgnoreCase);
        var talkers = new Dictionary<string, TalkerAccumulator>(StringComparer.OrdinalIgnoreCase);
        var flows = new Dictionary<string, FlowAccumulator>(StringComparer.OrdinalIgnoreCase);
        var arpIpToMacs = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
        var dnsDomainToIps = new Dictionary<string, (HashSet<string> Clients, int Count, int LongQueryCount)>(StringComparer.OrdinalIgnoreCase);
        var cleartextPortsObserved = new Dictionary<(int Port, string Proto), (HashSet<string> Endpoints, int Count)>();
        var inlineFindings = new List<PacketAnomalyFinding>();
        var inlineSeen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var allDomains = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        for (var i = 0; i < frames.Count; i++)
        {
            var f = frames[i];
            totalBytes += f.OriginalLength;

            if (f.TimestampUtc.HasValue)
            {
                firstTs ??= f.TimestampUtc;
                lastTs = f.TimestampUtc;
            }

            var relSec = (f.TimestampUtc.HasValue && firstTs.HasValue)
                ? Math.Round((f.TimestampUtc.Value - firstTs.Value).TotalSeconds, 4)
                : 0;

            var pkt = DecodePacketFrame(i + 1, f, relSec);

            if (report.SamplePackets.Count < MaxSamplePacketsReturned)
            {
                report.SamplePackets.Add(pkt);
            }

            var protoKey = !string.IsNullOrEmpty(pkt.AppProtocol) ? pkt.AppProtocol : pkt.NetworkProtocol;
            var curProto = protoAcc.GetValueOrDefault(protoKey);
            protoAcc[protoKey] = (curProto.Count + 1, curProto.Bytes + pkt.LengthBytes);

            if (!string.IsNullOrEmpty(pkt.ExtractedDomain))
            {
                allDomains.Add(pkt.ExtractedDomain);
            }

            if (pkt.NetworkProtocol == "ARP"
                && !string.IsNullOrEmpty(pkt.SrcMac)
                && pkt.SrcIp != "-"
                && pkt.SrcIp != "0.0.0.0")
            {
                if (!arpIpToMacs.TryGetValue(pkt.SrcIp, out var macs))
                {
                    macs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    arpIpToMacs[pkt.SrcIp] = macs;
                }
                macs.Add(pkt.SrcMac);
            }

            if (pkt.SrcIp != "-")
            {
                var srcAcc = GetOrAddTalker(talkers, pkt.SrcIp);
                srcAcc.RecordSent(pkt);

                if (pkt.DstIp != "-")
                {
                    var dstAcc = GetOrAddTalker(talkers, pkt.DstIp);
                    dstAcc.PacketsReceived++;

                    var flowKey = $"{pkt.NetworkProtocol}|{pkt.SrcIp}:{pkt.SrcPort ?? 0}->{pkt.DstIp}:{pkt.DstPort ?? 0}";
                    if (!flows.TryGetValue(flowKey, out var flowAcc))
                    {
                        flowAcc = new FlowAccumulator(pkt.SrcIp, pkt.SrcPort, pkt.DstIp, pkt.DstPort, pkt.NetworkProtocol);
                        flows[flowKey] = flowAcc;
                    }
                    flowAcc.Record(pkt);
                }
            }

            if (pkt.AppProtocol == "DNS" && !string.IsNullOrEmpty(pkt.ExtractedDomain))
            {
                var dom = pkt.ExtractedDomain;
                if (!dnsDomainToIps.TryGetValue(dom, out var dAcc))
                {
                    dAcc = (new HashSet<string>(StringComparer.OrdinalIgnoreCase), 0, 0);
                }
                if (pkt.SrcIp != "-")
                {
                    dAcc.Clients.Add(pkt.SrcIp);
                }
                dAcc.Count++;
                if (dom.Length > 52)
                {
                    dAcc.LongQueryCount++;
                }
                dnsDomainToIps[dom] = dAcc;
            }

            if (pkt.DstPort is int dp && RiskyCleartextPorts.Contains(dp))
            {
                var key = (dp, GetPortServiceName(dp));
                if (!cleartextPortsObserved.TryGetValue(key, out var cAcc))
                {
                    cAcc = (new HashSet<string>(StringComparer.OrdinalIgnoreCase), 0);
                }
                cAcc.Endpoints.Add($"{pkt.SrcIp} → {pkt.DstIp}:{dp}");
                cAcc.Count++;
                cleartextPortsObserved[key] = cAcc;
            }

            if (!string.IsNullOrEmpty(pkt.ExtractedProxyLeak)
                && inlineFindings.Count < 40
                && inlineSeen.Add($"{pkt.SrcIp}|{pkt.DstIp}|{pkt.ExtractedProxyLeak}"))
            {
                inlineFindings.Add(new PacketAnomalyFinding
                {
                    RuleId = "PKT-3004",
                    Title = "Lộ thông tin / Tấn công văn bản rõ trong gói tin L7",
                    Severity = pkt.ExtractedProxyLeak.Contains("Tấn công", StringComparison.OrdinalIgnoreCase) ? "Critical" : "Warning",
                    SourceIp = pkt.SrcIp,
                    TargetInfo = $"{pkt.DstIp}:{pkt.DstPort}",
                    Evidence = pkt.ExtractedProxyLeak,
                    Recommendation = "Chuyển dịch vụ sang HTTPS/TLS để mã hóa payload và cấu hình Reverse Proxy ẩn/lọc header chuyển tiếp nội bộ."
                });
            }
        }

        // Behavioral & network-wide detections
        var behavioralFindings = new List<PacketAnomalyFinding>();

        // PKT-3001: TCP SYN Port Scan & PKT-3002: SYN Flood
        foreach (var t in talkers.Values)
        {
            if (t.UniqueDstPortsScanned.Count >= 15)
            {
                behavioralFindings.Add(new PacketAnomalyFinding
                {
                    RuleId = "PKT-3001",
                    Title = "Quét cổng TCP hàng loạt (Port Scan / Nmap)",
                    Severity = "Critical",
                    SourceIp = t.Ip,
                    TargetInfo = $"{t.UniqueDstPortsScanned.Count} cổng khác nhau trên {string.Join(", ", t.TargetsScanned.Take(3))}",
                    Evidence = $"IP {t.Ip} gửi gói TCP SYN tới {t.UniqueDstPortsScanned.Count} cổng đích khác nhau (tổng {t.SynOnlyCount} gói SYN).",
                    Recommendation = "Kiểm tra máy nguồn nghi cài Nmap/công cụ quét mạng và chặn quét cổng tại Switch/Firewall."
                });
            }

            if (t.SynOnlyCount >= 100 && t.SynOnlyCount > t.AckCount * 3)
            {
                behavioralFindings.Add(new PacketAnomalyFinding
                {
                    RuleId = "PKT-3002",
                    Title = "Nghi vấn SYN Flood / Tấn công từ chối dịch vụ",
                    Severity = "Critical",
                    SourceIp = t.Ip,
                    TargetInfo = string.Join(", ", t.TargetsScanned.Take(3)),
                    Evidence = $"Phát hiện {t.SynOnlyCount} gói SYN không hoàn tất bắt tay (so với {t.AckCount} gói ACK).",
                    Recommendation = "Bật SYN Cookies trên Server/Gateway và giới hạn tốc độ kết nối mới từ IP nguồn."
                });
            }
        }

        // PKT-3003: ARP Spoofing
        foreach (var kv in arpIpToMacs.Where(k => k.Value.Count >= 2))
        {
            behavioralFindings.Add(new PacketAnomalyFinding
            {
                RuleId = "PKT-3003",
                Title = "Nghi vấn ARP Spoofing / Xung đột địa chỉ MAC (MITM)",
                Severity = "Critical",
                SourceIp = kv.Key,
                TargetInfo = string.Join(" vs ", kv.Value.Take(4)),
                Evidence = $"Cùng một IP {kv.Key} bị {kv.Value.Count} địa chỉ MAC khác nhau quảng bá trong bảng ARP.",
                Recommendation = "Bật Dynamic ARP Inspection (DAI) và DHCP Snooping trên Switch quản lý để chống nghe lén LAN."
            });
        }

        // PKT-3005: DNS Tunneling / Long DNS queries
        foreach (var kv in dnsDomainToIps)
        {
            if (kv.Value.LongQueryCount > 0 || kv.Value.Count >= 40)
            {
                behavioralFindings.Add(new PacketAnomalyFinding
                {
                    RuleId = "PKT-3005",
                    Title = kv.Value.LongQueryCount > 0
                        ? "Nghi vấn DNS Tunneling / Subdomain dài bất thường"
                        : "Truy vấn DNS dồn dập bất thường tới một tên miền",
                    Severity = "Warning",
                    SourceIp = string.Join(", ", kv.Value.Clients.Take(3)),
                    TargetInfo = kv.Key.Length > 80 ? kv.Key[..77] + "..." : kv.Key,
                    Evidence = $"Tên miền dài {kv.Key.Length} ký tự, xuất hiện {kv.Value.Count} lần trong tệp capture.",
                    Recommendation = "Kiểm tra máy trạm nguồn có chạy đường hầm DNS (iodine/dnscat) hoặc phần mềm C2 liên lạc qua DNS hay không."
                });
            }
        }

        // PKT-3006: Cleartext risky protocols
        foreach (var kv in cleartextPortsObserved)
        {
            behavioralFindings.Add(new PacketAnomalyFinding
            {
                RuleId = "PKT-3006",
                Title = $"Phát hiện lưu lượng qua cổng dịch vụ nhạy cảm/không mã hóa ({kv.Key.Proto} :{kv.Key.Port})",
                Severity = kv.Key.Port is 23 or 445 or 3389 ? "Warning" : "Warning",
                SourceIp = kv.Value.Endpoints.FirstOrDefault() ?? "-",
                TargetInfo = $"Cổng {kv.Key.Port}/{kv.Key.Proto}",
                Evidence = $"Ghi nhận {kv.Value.Count} gói tin ({kv.Value.Endpoints.Count} luồng kết nối) qua cổng {kv.Key.Port}.",
                Recommendation = $"Tắt dịch vụ cũ (như Telnet 23) hoặc giới hạn truy cập cổng {kv.Key.Port} qua VPN/SSH và VLAN quản trị."
            });
        }

        var allFindings = behavioralFindings.Concat(inlineFindings)
            .OrderByDescending(f => f.Severity == "Critical")
            .ToList();

        double durationSec = 0;
        if (firstTs.HasValue && lastTs.HasValue && lastTs.Value > firstTs.Value)
        {
            durationSec = (lastTs.Value - firstTs.Value).TotalSeconds;
        }

        sw.Stop();

        report.TotalPackets = frames.Count;
        report.TotalBytes = totalBytes;
        report.CaptureDurationSeconds = Math.Round(durationSec, 2);
        report.PacketsPerSecond = durationSec > 0.05 ? Math.Round(frames.Count / durationSec, 1) : frames.Count;
        report.AverageMbps = durationSec > 0.05 ? Math.Round((totalBytes * 8.0) / (durationSec * 1_000_000.0), 3) : 0;
        report.UniqueFlowsCount = flows.Count;
        report.CriticalAlertsCount = allFindings.Count(f => f.Severity == "Critical");
        report.WarningAlertsCount = allFindings.Count(f => f.Severity == "Warning");
        report.AnalysisDurationMs = sw.ElapsedMilliseconds;
        report.Findings = allFindings;
        report.ExtractedDomains = allDomains.OrderBy(d => d).Take(60).ToList();

        report.ProtocolStats = protoAcc
            .Select(kv => new PacketProtocolStat
            {
                Protocol = kv.Key,
                PacketCount = kv.Value.Count,
                TotalBytes = kv.Value.Bytes,
                PercentPackets = Math.Round(kv.Value.Count * 100.0 / frames.Count, 1)
            })
            .OrderByDescending(p => p.PacketCount)
            .ToList();

        report.TopTalkers = talkers.Values
            .OrderByDescending(t => t.PacketsSent)
            .Take(10)
            .Select(t => t.ToStat())
            .ToList();

        report.TopFlows = flows.Values
            .OrderByDescending(fl => fl.PacketCount)
            .Take(25)
            .Select(fl => fl.ToSummary())
            .ToList();

        CacheReport(report);
        return report;
    }

    private static ParsedPacketItem DecodePacketFrame(int number, RawCapturedFrame frame, double relSeconds)
    {
        var pkt = new ParsedPacketItem
        {
            PacketNumber = number,
            TimestampUtc = frame.TimestampUtc,
            TimestampText = frame.TimestampUtc.HasValue ? VietnamTimeHelper.Format(frame.TimestampUtc.Value) : "-",
            RelativeSeconds = relSeconds,
            LengthBytes = frame.OriginalLength
        };

        var span = frame.Data.AsSpan();
        int l3Offset;
        ushort etherType = 0;

        switch (frame.LinkType)
        {
            case 1: // Ethernet II
                pkt.LinkProtocol = "Ethernet";
                if (span.Length < 14)
                {
                    pkt.InfoSummary = "Truncated Ethernet frame";
                    return pkt;
                }

                pkt.DstMac = FormatMac(span[..6]);
                pkt.SrcMac = FormatMac(span.Slice(6, 6));
                etherType = BinaryPrimitives.ReadUInt16BigEndian(span.Slice(12, 2));
                l3Offset = 14;
                while ((etherType == 0x8100 || etherType == 0x88A8) && l3Offset + 4 <= span.Length)
                {
                    etherType = BinaryPrimitives.ReadUInt16BigEndian(span.Slice(l3Offset + 2, 2));
                    l3Offset += 4;
                }
                break;

            case 101: // Raw IP
                pkt.LinkProtocol = "Raw IP";
                if (span.Length < 1)
                {
                    return pkt;
                }
                var ver = (span[0] >> 4) & 0x0F;
                etherType = ver == 6 ? (ushort)0x86DD : (ushort)0x0800;
                l3Offset = 0;
                break;

            case 0: // Null / BSD Loopback (Wireshark loopback on Windows)
            case 108:
                pkt.LinkProtocol = "Loopback";
                if (span.Length < 4)
                {
                    return pkt;
                }
                var family = BinaryPrimitives.ReadUInt32LittleEndian(span[..4]);
                var familyBe = BinaryPrimitives.ReadUInt32BigEndian(span[..4]);
                var fVal = family <= 100 ? family : familyBe;
                etherType = fVal == 2 ? (ushort)0x0800 : (ushort)0x86DD;
                l3Offset = 4;
                break;

            case 113: // Linux SLL
                pkt.LinkProtocol = "Linux SLL";
                if (span.Length < 16)
                {
                    return pkt;
                }
                etherType = BinaryPrimitives.ReadUInt16BigEndian(span.Slice(14, 2));
                l3Offset = 16;
                break;

            case 276: // Linux SLL2
                pkt.LinkProtocol = "Linux SLL2";
                if (span.Length < 20)
                {
                    return pkt;
                }
                etherType = BinaryPrimitives.ReadUInt16BigEndian(span[..2]);
                l3Offset = 20;
                break;

            default:
                pkt.LinkProtocol = $"LinkType {frame.LinkType}";
                pkt.InfoSummary = $"Unsupported LinkType ({frame.LinkType}), {frame.OriginalLength} bytes";
                return pkt;
        }

        if (l3Offset >= span.Length)
        {
            return pkt;
        }

        var l3 = span[l3Offset..];
        if (etherType == 0x0806)
        {
            DecodeArp(l3, pkt);
            return pkt;
        }

        if (etherType == 0x0800)
        {
            DecodeIPv4(l3, pkt);
            return pkt;
        }

        if (etherType == 0x86DD)
        {
            DecodeIPv6(l3, pkt);
            return pkt;
        }

        pkt.NetworkProtocol = $"Ether 0x{etherType:X4}";
        pkt.InfoSummary = $"EtherType 0x{etherType:X4} ({l3.Length} bytes)";
        return pkt;
    }

    private static void DecodeArp(ReadOnlySpan<byte> l3, ParsedPacketItem pkt)
    {
        pkt.NetworkProtocol = "ARP";
        if (l3.Length < 28)
        {
            pkt.InfoSummary = "Truncated ARP packet";
            return;
        }

        var op = BinaryPrimitives.ReadUInt16BigEndian(l3.Slice(6, 2));
        pkt.SrcMac = FormatMac(l3.Slice(8, 6));
        pkt.SrcIp = new IPAddress(l3.Slice(14, 4)).ToString();
        pkt.DstIp = new IPAddress(l3.Slice(24, 4)).ToString();
        pkt.InfoSummary = op == 1
            ? $"ARP Request: Ai có IP {pkt.DstIp}? Hỏi từ {pkt.SrcIp} ({pkt.SrcMac})"
            : $"ARP Reply: {pkt.SrcIp} đang ở MAC {pkt.SrcMac}";
    }

    private static void DecodeIPv4(ReadOnlySpan<byte> l3, ParsedPacketItem pkt)
    {
        if (l3.Length < 20)
        {
            pkt.InfoSummary = "Truncated IPv4 header";
            return;
        }

        var ihl = (l3[0] & 0x0F) * 4;
        if (ihl < 20 || ihl > l3.Length)
        {
            pkt.InfoSummary = "Invalid IPv4 IHL";
            return;
        }

        var totalLen = BinaryPrimitives.ReadUInt16BigEndian(l3.Slice(2, 2));
        pkt.Ttl = l3[8];
        var proto = l3[9];
        pkt.SrcIp = new IPAddress(l3.Slice(12, 4)).ToString();
        pkt.DstIp = new IPAddress(l3.Slice(16, 4)).ToString();

        var effectiveEnd = totalLen >= ihl && totalLen <= l3.Length ? totalLen : l3.Length;
        var l4 = l3[ihl..effectiveEnd];
        DecodeL4(proto, l4, pkt);
    }

    private static void DecodeIPv6(ReadOnlySpan<byte> l3, ParsedPacketItem pkt)
    {
        if (l3.Length < 40)
        {
            pkt.InfoSummary = "Truncated IPv6 header";
            return;
        }

        pkt.Ttl = l3[7]; // Hop Limit
        var nextHeader = l3[6];
        pkt.SrcIp = new IPAddress(l3.Slice(8, 16)).ToString();
        pkt.DstIp = new IPAddress(l3.Slice(24, 16)).ToString();

        var l4 = l3[40..];
        DecodeL4(nextHeader, l4, pkt);
    }

    private static void DecodeL4(byte proto, ReadOnlySpan<byte> l4, ParsedPacketItem pkt)
    {
        switch (proto)
        {
            case 1:
                pkt.NetworkProtocol = "ICMP";
                if (l4.Length >= 2)
                {
                    var icmpType = l4[0];
                    var typeLabel = icmpType switch
                    {
                        8 => "Echo (Ping) Request",
                        0 => "Echo (Ping) Reply",
                        3 => "Destination Unreachable",
                        11 => "Time Exceeded (Traceroute)",
                        _ => $"Type {icmpType}"
                    };
                    pkt.InfoSummary = $"ICMP {typeLabel} (Code {l4[1]}, TTL={pkt.Ttl})";
                }
                break;

            case 58:
                pkt.NetworkProtocol = "ICMPv6";
                pkt.InfoSummary = l4.Length >= 2 ? $"ICMPv6 Type {l4[0]} Code {l4[1]}" : "ICMPv6";
                break;

            case 6:
                pkt.NetworkProtocol = "TCP";
                if (l4.Length < 20)
                {
                    pkt.InfoSummary = "Truncated TCP";
                    return;
                }

                pkt.SrcPort = BinaryPrimitives.ReadUInt16BigEndian(l4[..2]);
                pkt.DstPort = BinaryPrimitives.ReadUInt16BigEndian(l4.Slice(2, 2));
                var dataOffset = ((l4[12] >> 4) & 0x0F) * 4;
                pkt.TcpFlags = FormatTcpFlags(l4[13]);

                var tcpPayload = dataOffset >= 20 && dataOffset <= l4.Length ? l4[dataOffset..] : ReadOnlySpan<byte>.Empty;
                pkt.InfoSummary = $"TCP {pkt.SrcPort} → {pkt.DstPort} [{pkt.TcpFlags}] Len={tcpPayload.Length}";
                InspectAppPayload(pkt, tcpPayload, isTcp: true);
                break;

            case 17:
                pkt.NetworkProtocol = "UDP";
                if (l4.Length < 8)
                {
                    pkt.InfoSummary = "Truncated UDP";
                    return;
                }

                pkt.SrcPort = BinaryPrimitives.ReadUInt16BigEndian(l4[..2]);
                pkt.DstPort = BinaryPrimitives.ReadUInt16BigEndian(l4.Slice(2, 2));
                var udpPayload = l4[8..];
                pkt.InfoSummary = $"UDP {pkt.SrcPort} → {pkt.DstPort} Len={udpPayload.Length}";
                InspectAppPayload(pkt, udpPayload, isTcp: false);
                break;

            default:
                pkt.NetworkProtocol = $"IP-Proto-{proto}";
                pkt.InfoSummary = $"Protocol {proto}, Payload {l4.Length} bytes";
                break;
        }
    }

    private static void InspectAppPayload(ParsedPacketItem pkt, ReadOnlySpan<byte> payload, bool isTcp)
    {
        if (payload.IsEmpty)
        {
            if (pkt.DstPort == 22 || pkt.SrcPort == 22) pkt.AppProtocol = "SSH";
            else if (pkt.DstPort == 3389 || pkt.SrcPort == 3389) pkt.AppProtocol = "RDP";
            else if (pkt.DstPort == 445 || pkt.SrcPort == 445) pkt.AppProtocol = "SMB";
            return;
        }

        // 1. DNS (Port 53)
        if (pkt.SrcPort == 53 || pkt.DstPort == 53)
        {
            var dnsSpan = isTcp && payload.Length > 2 ? payload[2..] : payload;
            if (TryParseDnsPacket(dnsSpan, out var domain, out var isResponse, out var rcode))
            {
                pkt.AppProtocol = "DNS";
                pkt.ExtractedDomain = domain;
                var kind = isResponse ? (rcode == 3 ? "Response NXDOMAIN" : "Response") : "Query";
                pkt.InfoSummary = $"DNS {kind}: {domain}";
                return;
            }
        }

        // 2. TLS ClientHello SNI extraction (Encrypted HTTPS metadata)
        if (isTcp && payload.Length > 45 && payload[0] == 0x16 && payload[1] == 0x03 && payload[5] == 0x01)
        {
            pkt.AppProtocol = "TLS/HTTPS";
            var sni = TryExtractTlsSni(payload);
            if (!string.IsNullOrEmpty(sni))
            {
                pkt.ExtractedDomain = sni;
                pkt.InfoSummary = $"TLS ClientHello SNI: {sni}";
            }
            else
            {
                pkt.InfoSummary = $"TLS ClientHello ({pkt.SrcPort} → {pkt.DstPort})";
            }
            return;
        }

        if (isTcp && (pkt.DstPort == 443 || pkt.SrcPort == 443 || pkt.DstPort == 8443 || pkt.SrcPort == 8443)
            && payload.Length >= 3 && payload[0] is 0x14 or 0x15 or 0x16 or 0x17 && payload[1] == 0x03)
        {
            pkt.AppProtocol = "TLS/HTTPS";
            pkt.InfoSummary = $"TLS Encrypted Data ({payload.Length} bytes)";
            return;
        }

        // 3. Plaintext HTTP Inspection
        if (isTcp && LooksLikeHttp(payload))
        {
            pkt.AppProtocol = "HTTP";
            var previewLen = Math.Min(payload.Length, 1500);
            var text = Encoding.ASCII.GetString(payload[..previewLen]);
            var lines = text.Split(new[] { "\r\n", "\n" }, StringSplitOptions.RemoveEmptyEntries);
            var firstLine = lines.Length > 0 ? lines[0] : string.Empty;
            var hostHeader = string.Empty;
            var leakNotes = new List<string>();

            foreach (var ln in lines.Skip(1))
            {
                if (ln.StartsWith("Host:", StringComparison.OrdinalIgnoreCase))
                {
                    hostHeader = ln[5..].Trim();
                }
                else if (ln.StartsWith("X-Forwarded-For:", StringComparison.OrdinalIgnoreCase)
                         || ln.StartsWith("Via:", StringComparison.OrdinalIgnoreCase)
                         || ln.StartsWith("Proxy-Authorization:", StringComparison.OrdinalIgnoreCase)
                         || ln.StartsWith("Authorization: Basic", StringComparison.OrdinalIgnoreCase))
                {
                    leakNotes.Add(Truncate(ln, 85));
                }
            }

            if (!string.IsNullOrEmpty(hostHeader))
            {
                pkt.ExtractedDomain = hostHeader;
            }

            try
            {
                var decoded = Uri.UnescapeDataString(text.Replace('+', ' '));
                var m = HttpAttackRegex.Match(decoded);
                if (m.Success)
                {
                    leakNotes.Add($"Tấn công HTTP trong payload: {Truncate(m.Value, 65)}");
                }
            }
            catch
            {
                // Ignore malformed percent encoding in raw packets.
            }

            if (leakNotes.Count > 0)
            {
                pkt.ExtractedProxyLeak = string.Join(" | ", leakNotes);
            }

            pkt.InfoSummary = string.IsNullOrEmpty(hostHeader)
                ? $"HTTP: {Truncate(firstLine, 95)}"
                : $"HTTP [{hostHeader}]: {Truncate(firstLine, 80)}";
            return;
        }

        // 4. Cleartext FTP / SMTP / Telnet inspection
        if (isTcp && (pkt.DstPort == 21 || pkt.SrcPort == 21 || pkt.DstPort == 23 || pkt.SrcPort == 23))
        {
            pkt.AppProtocol = pkt.DstPort == 21 || pkt.SrcPort == 21 ? "FTP" : "Telnet";
            var ascii = ExtractPrintableAscii(payload, 100);
            if (!string.IsNullOrWhiteSpace(ascii))
            {
                pkt.InfoSummary = $"{pkt.AppProtocol}: {ascii}";
                if (ascii.StartsWith("USER ", StringComparison.OrdinalIgnoreCase)
                    || ascii.StartsWith("PASS ", StringComparison.OrdinalIgnoreCase))
                {
                    pkt.ExtractedProxyLeak = $"Thông tin xác thực {pkt.AppProtocol} không mã hóa: {Truncate(ascii, 40)}";
                }
            }
        }
    }

    private static bool TryParseDnsPacket(ReadOnlySpan<byte> dns, out string domain, out bool isResponse, out int rcode)
    {
        domain = string.Empty;
        isResponse = false;
        rcode = 0;

        if (dns.Length < 13)
        {
            return false;
        }

        var flags = BinaryPrimitives.ReadUInt16BigEndian(dns.Slice(2, 2));
        isResponse = (flags & 0x8000) != 0;
        rcode = flags & 0x000F;
        var qdCount = BinaryPrimitives.ReadUInt16BigEndian(dns.Slice(4, 2));
        if (qdCount == 0)
        {
            return false;
        }

        var labels = new List<string>();
        var pos = 12;
        var guard = 0;
        while (pos < dns.Length && guard++ < 64)
        {
            var len = dns[pos++];
            if (len == 0)
            {
                break;
            }
            if ((len & 0xC0) == 0xC0)
            {
                break; // Compression pointer not expected inside first QNAME
            }
            if (pos + len > dns.Length)
            {
                return false;
            }

            labels.Add(Encoding.ASCII.GetString(dns.Slice(pos, len)));
            pos += len;
        }

        if (labels.Count == 0)
        {
            return false;
        }

        domain = string.Join(".", labels);
        return true;
    }

    private static string? TryExtractTlsSni(ReadOnlySpan<byte> data)
    {
        try
        {
            // TLS Record (5) + Handshake header (4) + Version (2) + Random (32) = 43
            var pos = 43;
            if (pos >= data.Length) return null;

            var sessionIdLen = data[pos];
            pos += 1 + sessionIdLen;
            if (pos + 2 > data.Length) return null;

            var cipherSuitesLen = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(pos, 2));
            pos += 2 + cipherSuitesLen;
            if (pos + 1 > data.Length) return null;

            var compMethodsLen = data[pos];
            pos += 1 + compMethodsLen;
            if (pos + 2 > data.Length) return null;

            var extensionsLen = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(pos, 2));
            pos += 2;
            var extEnd = Math.Min(data.Length, pos + extensionsLen);

            while (pos + 4 <= extEnd)
            {
                var extType = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(pos, 2));
                var extLen = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(pos + 2, 2));
                pos += 4;
                if (pos + extLen > extEnd) break;

                if (extType == 0x0000 && extLen >= 5)
                {
                    var nameType = data[pos + 2];
                    var hostLen = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(pos + 3, 2));
                    if (nameType == 0 && pos + 5 + hostLen <= pos + extLen)
                    {
                        return Encoding.ASCII.GetString(data.Slice(pos + 5, hostLen));
                    }
                }
                pos += extLen;
            }
        }
        catch
        {
            // Ignore malformed TLS extensions cleanly.
        }

        return null;
    }

    private static bool LooksLikeHttp(ReadOnlySpan<byte> payload)
    {
        if (payload.Length < 4) return false;
        return payload.StartsWith("GET "u8)
               || payload.StartsWith("POST "u8)
               || payload.StartsWith("PUT "u8)
               || payload.StartsWith("DELETE "u8)
               || payload.StartsWith("HEAD "u8)
               || payload.StartsWith("OPTIONS "u8)
               || payload.StartsWith("PATCH "u8)
               || payload.StartsWith("CONNECT "u8)
               || payload.StartsWith("HTTP/1."u8);
    }

    private string SaveFramesAsClassicPcap(List<RawCapturedFrame> frames, uint linkType)
    {
        Directory.CreateDirectory(_capturesDirectory);
        var fileName = $"live-{VietnamTimeHelper.NowVietnam():yyyyMMdd-HHmmss}.pcap";
        var fullPath = Path.Combine(_capturesDirectory, fileName);

        using var fs = new FileStream(fullPath, FileMode.Create, FileAccess.Write, FileShare.Read);
        using var bw = new BinaryWriter(fs);

        // Classic Little-Endian libpcap Global Header (24 bytes)
        bw.Write(0xA1B2C3D4u);
        bw.Write((ushort)2);
        bw.Write((ushort)4);
        bw.Write(0);
        bw.Write(0u);
        bw.Write(65535u);
        bw.Write(linkType);

        foreach (var f in frames)
        {
            var dto = f.TimestampUtc.HasValue ? new DateTimeOffset(f.TimestampUtc.Value, TimeSpan.Zero) : DateTimeOffset.UtcNow;
            var unixSec = (uint)Math.Max(0, dto.ToUnixTimeSeconds());
            var usec = (uint)((dto.Ticks % TimeSpan.TicksPerSecond) / 10);

            bw.Write(unixSec);
            bw.Write(usec);
            bw.Write((uint)f.Data.Length);
            bw.Write((uint)f.OriginalLength);
            bw.Write(f.Data);
        }

        return fullPath;
    }

    private static string GetPortServiceName(int port) => port switch
    {
        21 => "FTP",
        23 => "Telnet",
        445 => "SMB",
        1433 => "SQL Server",
        3306 => "MySQL",
        3389 => "RDP",
        _ => "Service"
    };

    private static string FormatMac(ReadOnlySpan<byte> mac)
        => $"{mac[0]:X2}:{mac[1]:X2}:{mac[2]:X2}:{mac[3]:X2}:{mac[4]:X2}:{mac[5]:X2}";

    private static string FormatTcpFlags(byte b)
    {
        var list = new List<string>(6);
        if ((b & 0x02) != 0) list.Add("SYN");
        if ((b & 0x10) != 0) list.Add("ACK");
        if ((b & 0x01) != 0) list.Add("FIN");
        if ((b & 0x04) != 0) list.Add("RST");
        if ((b & 0x08) != 0) list.Add("PSH");
        if ((b & 0x20) != 0) list.Add("URG");
        return list.Count > 0 ? string.Join(",", list) : "-";
    }

    private static string ExtractPrintableAscii(ReadOnlySpan<byte> payload, int maxLen)
    {
        var sb = new StringBuilder(Math.Min(payload.Length, maxLen));
        var len = Math.Min(payload.Length, maxLen);
        for (var i = 0; i < len; i++)
        {
            var c = payload[i];
            if (c >= 32 && c <= 126)
            {
                sb.Append((char)c);
            }
            else if (c == '\r' || c == '\n')
            {
                sb.Append(' ');
            }
        }
        return sb.ToString().Trim();
    }

    private static ushort ReadU16(ReadOnlySpan<byte> span, bool littleEndian)
        => littleEndian ? BinaryPrimitives.ReadUInt16LittleEndian(span) : BinaryPrimitives.ReadUInt16BigEndian(span);

    private static uint ReadU32(ReadOnlySpan<byte> span, bool littleEndian)
        => littleEndian ? BinaryPrimitives.ReadUInt32LittleEndian(span) : BinaryPrimitives.ReadUInt32BigEndian(span);

    private static DateTime? SafeUnixTimestamp(double unixSeconds)
    {
        if (double.IsNaN(unixSeconds) || double.IsInfinity(unixSeconds) || unixSeconds < 0 || unixSeconds > 4_102_444_800)
        {
            return null;
        }
        return DateTime.UnixEpoch.AddSeconds(unixSeconds);
    }

    private static async Task<byte[]?> ReadExactBytesAsync(Stream stream, int count, CancellationToken ct)
    {
        var buf = new byte[count];
        return await ReadExactBytesAsync(stream, buf, count, ct) ? buf : null;
    }

    private static async Task<bool> ReadExactBytesAsync(Stream stream, byte[] buffer, int count, CancellationToken ct)
    {
        var offset = 0;
        while (offset < count)
        {
            var read = await stream.ReadAsync(buffer.AsMemory(offset, count - offset), ct);
            if (read == 0)
            {
                return false;
            }
            offset += read;
        }
        return true;
    }

    private static PacketAnalysisReport CreateErrorReport(string sourceLabel, string errorMessage) => new()
    {
        SourceLabel = sourceLabel,
        AnalyzedAtVn = VietnamTimeHelper.Format(DateTime.UtcNow),
        ErrorMessage = errorMessage
    };

    private void CacheReport(PacketAnalysisReport report)
    {
        _reportCache[report.ReportId] = report;
        _reportOrder.Enqueue(report.ReportId);
        while (_reportOrder.Count > 5 && _reportOrder.TryDequeue(out var oldId))
        {
            _reportCache.TryRemove(oldId, out _);
        }
    }

    private static TalkerAccumulator GetOrAddTalker(Dictionary<string, TalkerAccumulator> dict, string ip)
    {
        if (!dict.TryGetValue(ip, out var acc))
        {
            acc = new TalkerAccumulator(ip);
            dict[ip] = acc;
        }
        return acc;
    }

    private static string Truncate(string text, int maxLen)
        => text.Length <= maxLen ? text : text[..(maxLen - 3)] + "...";

    private static string CsvCell(string? value)
    {
        var safe = value ?? string.Empty;
        if (safe.Length > 1 && (safe[0] == '=' || safe[0] == '+' || safe[0] == '@' || safe[0] == '-'))
        {
            safe = "'" + safe;
        }
        return "\"" + safe.Replace("\"", "\"\"") + "\"";
    }

    private sealed class TalkerAccumulator
    {
        public TalkerAccumulator(string ip) => Ip = ip;
        public string Ip { get; }
        public int PacketsSent { get; private set; }
        public int PacketsReceived { get; set; }
        public long BytesSent { get; private set; }
        public int SynOnlyCount { get; private set; }
        public int AckCount { get; private set; }
        public HashSet<int> UniqueDstPortsScanned { get; } = new();
        public HashSet<string> TargetsScanned { get; } = new(StringComparer.OrdinalIgnoreCase);

        public void RecordSent(ParsedPacketItem pkt)
        {
            PacketsSent++;
            BytesSent += pkt.LengthBytes;

            if (pkt.NetworkProtocol == "TCP" && pkt.DstPort is int dp)
            {
                if (pkt.TcpFlags == "SYN")
                {
                    SynOnlyCount++;
                    UniqueDstPortsScanned.Add(dp);
                    if (pkt.DstIp != "-")
                    {
                        TargetsScanned.Add(pkt.DstIp);
                    }
                }
                else if (pkt.TcpFlags.Contains("ACK", StringComparison.Ordinal))
                {
                    AckCount++;
                }
            }
        }

        public PacketTalkerStat ToStat() => new()
        {
            IpAddress = Ip,
            PacketsSent = PacketsSent,
            PacketsReceived = PacketsReceived,
            BytesSent = BytesSent,
            UniqueDstPorts = UniqueDstPortsScanned.Count,
            SynOnlyCount = SynOnlyCount
        };
    }

    private sealed class FlowAccumulator
    {
        private readonly string _srcIp;
        private readonly int? _srcPort;
        private readonly string _dstIp;
        private readonly int? _dstPort;
        private readonly string _proto;
        private string _appProto = string.Empty;
        private string _domainOrSni = string.Empty;
        private readonly HashSet<string> _flags = new(StringComparer.Ordinal);
        public int PacketCount { get; private set; }
        public long TotalBytes { get; private set; }

        public FlowAccumulator(string srcIp, int? srcPort, string dstIp, int? dstPort, string proto)
        {
            _srcIp = srcIp;
            _srcPort = srcPort;
            _dstIp = dstIp;
            _dstPort = dstPort;
            _proto = proto;
        }

        public void Record(ParsedPacketItem pkt)
        {
            PacketCount++;
            TotalBytes += pkt.LengthBytes;
            if (string.IsNullOrEmpty(_appProto) && !string.IsNullOrEmpty(pkt.AppProtocol))
            {
                _appProto = pkt.AppProtocol;
            }
            if (string.IsNullOrEmpty(_domainOrSni) && !string.IsNullOrEmpty(pkt.ExtractedDomain))
            {
                _domainOrSni = pkt.ExtractedDomain;
            }
            if (!string.IsNullOrEmpty(pkt.TcpFlags) && pkt.TcpFlags != "-")
            {
                foreach (var fl in pkt.TcpFlags.Split(',', StringSplitOptions.RemoveEmptyEntries))
                {
                    _flags.Add(fl);
                }
            }
        }

        public PacketFlowSummary ToSummary() => new()
        {
            SrcIp = _srcIp,
            SrcPort = _srcPort,
            DstIp = _dstIp,
            DstPort = _dstPort,
            Protocol = _proto,
            AppProtocol = _appProto,
            DomainOrSni = _domainOrSni,
            PacketCount = PacketCount,
            TotalBytes = TotalBytes,
            FlagsObserved = _flags.Count > 0 ? string.Join(",", _flags.OrderBy(x => x)) : "-"
        };
    }
}
