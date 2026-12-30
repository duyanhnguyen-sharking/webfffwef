using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using SchoolNetMonitor.Web.Data;
using SchoolNetMonitor.Web.Models;

namespace SchoolNetMonitor.Web.Services;

public class IspQualityService
{
    private const int RetentionDays = 30;
    private const long MaxDownloadBytesCap = 5 * 1024 * 1024;
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    private readonly string _settingsFilePath;
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly RealNetworkInspectorService _inspector;
    private readonly ILogger<IspQualityService> _logger;
    private readonly object _fileLock = new();
    private readonly SemaphoreSlim _measureLock = new(1, 1);

    public IspQualityService(
        IWebHostEnvironment env,
        IHttpClientFactory httpClientFactory,
        RealNetworkInspectorService inspector,
        ILogger<IspQualityService> logger)
    {
        var appDataDir = Path.Combine(env.ContentRootPath, "App_Data");
        Directory.CreateDirectory(appDataDir);
        _settingsFilePath = Path.Combine(appDataDir, "isp-quality-settings.json");
        _httpClientFactory = httpClientFactory;
        _inspector = inspector;
        _logger = logger;

        var legacyPath = Path.Combine(env.ContentRootPath, "isp-quality-settings.json");
        if (!File.Exists(_settingsFilePath) && File.Exists(legacyPath))
        {
            try { File.Move(legacyPath, _settingsFilePath); } catch { }
        }

        if (!File.Exists(_settingsFilePath))
        {
            SaveSettings(new IspQualitySettings());
        }
    }

    public IspQualitySettings GetSettings()
    {
        lock (_fileLock)
        {
            if (!File.Exists(_settingsFilePath))
            {
                return new IspQualitySettings();
            }

            try
            {
                var json = File.ReadAllText(_settingsFilePath);
                var loaded = JsonSerializer.Deserialize<IspQualitySettings>(json);
                return NormalizeSettings(loaded ?? new IspQualitySettings());
            }
            catch
            {
                return new IspQualitySettings();
            }
        }
    }

    public void SaveSettings(IspQualitySettings settings)
    {
        var normalized = NormalizeSettings(settings);
        lock (_fileLock)
        {
            var json = JsonSerializer.Serialize(normalized, JsonOptions);
            File.WriteAllText(_settingsFilePath, json);
        }
    }

    public string ResolveActiveLocalDnsServer()
    {
        var profile = _inspector.GetActiveNetworkProfile();
        var ispDns = profile.DnsServers.FirstOrDefault(d =>
            !string.IsNullOrWhiteSpace(d)
            && d != "8.8.8.8"
            && d != "1.1.1.1"
            && IPAddress.TryParse(d, out var ip)
            && ip.AddressFamily == AddressFamily.InterNetwork);

        if (!string.IsNullOrWhiteSpace(ispDns))
        {
            return ispDns;
        }

        if (!string.IsNullOrWhiteSpace(profile.GatewayIp)
            && IPAddress.TryParse(profile.GatewayIp, out var gw)
            && gw.AddressFamily == AddressFamily.InterNetwork)
        {
            return profile.GatewayIp;
        }

        return string.Empty;
    }

    public async Task<IspQualityRecord> MeasureAndSaveAsync(
        AppDbContext db,
        string triggerSource,
        CancellationToken ct = default)
    {
        await _measureLock.WaitAsync(ct);
        try
        {
            var settings = GetSettings();
            var nowUtc = DateTime.UtcNow;
            var nowVnDto = VietnamTimeHelper.NowVietnam();
            var localDns = ResolveActiveLocalDnsServer();
            var notes = new List<string>();

            // 1. Multi-sample ICMP Ping -> Avg/Min/Max Latency, Jitter, Packet Loss
            var pingStats = await MeasurePingSeriesAsync(settings.PingHost, settings.PingSamplesCount, ct);
            if (!string.IsNullOrEmpty(pingStats.ErrorNote))
            {
                notes.Add(pingStats.ErrorNote);
            }

            // 2. Direct UDP:53 DNS comparison (8.8.8.8 vs 1.1.1.1 vs Local/ISP DNS)
            var googleDnsTask = MeasureUdpDnsServerAsync("8.8.8.8", settings.DnsTestDomain, ct);
            var cfDnsTask = MeasureUdpDnsServerAsync("1.1.1.1", settings.DnsTestDomain, ct);
            var ispDnsTask = !string.IsNullOrWhiteSpace(localDns)
                ? MeasureUdpDnsServerAsync(localDns, settings.DnsTestDomain, ct)
                : Task.FromResult<double?>(null);

            await Task.WhenAll(googleDnsTask, cfDnsTask, ispDnsTask);

            // 3. Optional real HTTP download speed test
            double? downloadMbps = null;
            long downloadBytes = 0;
            var speedSource = string.Empty;
            if (settings.EnableDownloadSpeedTest && !string.IsNullOrWhiteSpace(settings.SpeedTestUrl))
            {
                var (mbps, bytes, source, speedErr) = await MeasureDownloadSpeedAsync(settings.SpeedTestUrl, ct);
                downloadMbps = mbps;
                downloadBytes = bytes;
                speedSource = source;
                if (!string.IsNullOrEmpty(speedErr))
                {
                    notes.Add(speedErr);
                }
            }

            var grade = ClassifyQuality(pingStats.PacketLossPct, pingStats.AvgMs, pingStats.JitterMs, downloadMbps);

            var record = new IspQualityRecord
            {
                MeasuredAtUtc = nowUtc,
                MeasuredAtVn = nowVnDto.ToString("dd/MM HH:mm:ss", CultureInfo.InvariantCulture),
                HourOfDayVn = nowVnDto.Hour,
                TriggerSource = triggerSource,
                TargetHost = settings.PingHost,
                AvgLatencyMs = pingStats.AvgMs,
                MinLatencyMs = pingStats.MinMs,
                MaxLatencyMs = pingStats.MaxMs,
                JitterMs = pingStats.JitterMs,
                PacketLossPct = pingStats.PacketLossPct,
                GoogleDnsMs = googleDnsTask.Result,
                CloudflareDnsMs = cfDnsTask.Result,
                IspLocalDnsMs = ispDnsTask.Result,
                IspLocalDnsServer = string.IsNullOrWhiteSpace(localDns) ? "-" : localDns,
                DownloadMbps = downloadMbps,
                DownloadBytes = downloadBytes,
                SpeedTestSource = speedSource,
                QualityGrade = grade,
                Notes = notes.Count > 0 ? string.Join(" | ", notes) : "OK"
            };

            db.IspQualityRecords.Add(record);
            await db.SaveChangesAsync(ct);

            var cutoff = nowUtc.AddDays(-RetentionDays);
            await db.IspQualityRecords.Where(r => r.MeasuredAtUtc < cutoff).ExecuteDeleteAsync(ct);

            return record;
        }
        finally
        {
            _measureLock.Release();
        }
    }

    public async Task<IspQualityPageViewModel> BuildPageViewModelAsync(
        AppDbContext db,
        int days = 7,
        CancellationToken ct = default)
    {
        var selectedDays = days is 1 or 7 or 14 or 30 ? days : 7;
        var cutoff = DateTime.UtcNow.AddDays(-selectedDays);
        var records = await db.IspQualityRecords
            .Where(r => r.MeasuredAtUtc >= cutoff)
            .OrderByDescending(r => r.MeasuredAtUtc)
            .ToListAsync(ct);

        var localDns = ResolveActiveLocalDnsServer();
        var vm = new IspQualityPageViewModel
        {
            SelectedDays = selectedDays,
            Settings = GetSettings(),
            ActiveLocalDnsServer = string.IsNullOrWhiteSpace(localDns) ? "Không phát hiện" : localDns,
            LatestRecord = records.FirstOrDefault(),
            TotalMeasurements = records.Count,
            RecentRecords = records.Take(60).ToList()
        };

        if (records.Count > 0)
        {
            var reachable = records.Where(r => r.PacketLossPct < 100).ToList();
            vm.AvgLatencyMs = reachable.Count > 0 ? Math.Round(reachable.Average(r => r.AvgLatencyMs), 2) : 0;
            vm.AvgJitterMs = reachable.Count > 0 ? Math.Round(reachable.Average(r => r.JitterMs), 2) : 0;
            vm.AvgPacketLossPct = Math.Round(records.Average(r => r.PacketLossPct), 2);

            var speedSamples = records.Where(r => r.DownloadMbps.HasValue && r.DownloadMbps.Value > 0).ToList();
            vm.AvgDownloadMbps = speedSamples.Count > 0 ? Math.Round(speedSamples.Average(r => r.DownloadMbps!.Value), 2) : null;

            vm.AvgGoogleDnsMs = AverageNullable(records.Select(r => r.GoogleDnsMs));
            vm.AvgCloudflareDnsMs = AverageNullable(records.Select(r => r.CloudflareDnsMs));
            vm.AvgIspLocalDnsMs = AverageNullable(records.Select(r => r.IspLocalDnsMs));

            var dnsChoices = new List<(string Label, double Ms)>();
            if (vm.AvgGoogleDnsMs.HasValue) dnsChoices.Add(("Google (8.8.8.8)", vm.AvgGoogleDnsMs.Value));
            if (vm.AvgCloudflareDnsMs.HasValue) dnsChoices.Add(("Cloudflare (1.1.1.1)", vm.AvgCloudflareDnsMs.Value));
            if (vm.AvgIspLocalDnsMs.HasValue) dnsChoices.Add(($"ISP/Nội bộ ({vm.ActiveLocalDnsServer})", vm.AvgIspLocalDnsMs.Value));

            if (dnsChoices.Count > 0)
            {
                var bestDns = dnsChoices.OrderBy(x => x.Ms).First();
                vm.FastestDnsLabel = $"{bestDns.Label} ({bestDns.Ms} ms)";
            }
        }

        // Build 24-hour (00h..23h VN) congestion profile
        var byHour = records
            .GroupBy(r => r.HourOfDayVn)
            .ToDictionary(g => g.Key, g => g.ToList());

        HourlyIspPoint? slowestHour = null;
        for (var h = 0; h < 24; h++)
        {
            var hRecs = byHour.GetValueOrDefault(h) ?? new List<IspQualityRecord>();
            var hReach = hRecs.Where(r => r.PacketLossPct < 100).ToList();
            var hSpeed = hRecs.Where(r => r.DownloadMbps.HasValue && r.DownloadMbps.Value > 0).ToList();

            var pt = new HourlyIspPoint
            {
                Hour = h,
                Label = $"{h:00}h",
                SamplesCount = hRecs.Count,
                AvgLatencyMs = hReach.Count > 0 ? Math.Round(hReach.Average(r => r.AvgLatencyMs), 1) : null,
                AvgJitterMs = hReach.Count > 0 ? Math.Round(hReach.Average(r => r.JitterMs), 1) : null,
                AvgPacketLossPct = hRecs.Count > 0 ? Math.Round(hRecs.Average(r => r.PacketLossPct), 1) : null,
                AvgDownloadMbps = hSpeed.Count > 0 ? Math.Round(hSpeed.Average(r => r.DownloadMbps!.Value), 2) : null
            };
            vm.HourlyProfile.Add(pt);

            if (pt.AvgLatencyMs.HasValue && (slowestHour == null || pt.AvgLatencyMs.Value > slowestHour.AvgLatencyMs!.Value))
            {
                slowestHour = pt;
            }
        }

        if (slowestHour != null)
        {
            vm.PeakSlowHourLabel = $"{slowestHour.Label} (TB {slowestHour.AvgLatencyMs} ms)";
        }

        return vm;
    }

    public byte[] BuildCsvBytes(List<IspQualityRecord> records)
    {
        var sb = new StringBuilder();
        sb.AppendLine("MeasuredAt_VN,HourVN,Trigger,TargetHost,AvgLatencyMs,MinLatencyMs,MaxLatencyMs,JitterMs,PacketLossPct,GoogleDnsMs,CloudflareDnsMs,IspLocalDnsServer,IspLocalDnsMs,DownloadMbps,QualityGrade,Notes");
        foreach (var r in records)
        {
            sb.AppendLine(string.Join(",",
                CsvCell(r.MeasuredAtVn),
                CsvCell(r.HourOfDayVn.ToString(CultureInfo.InvariantCulture)),
                CsvCell(r.TriggerSource),
                CsvCell(r.TargetHost),
                CsvCell(r.AvgLatencyMs.ToString(CultureInfo.InvariantCulture)),
                CsvCell(r.MinLatencyMs.ToString(CultureInfo.InvariantCulture)),
                CsvCell(r.MaxLatencyMs.ToString(CultureInfo.InvariantCulture)),
                CsvCell(r.JitterMs.ToString(CultureInfo.InvariantCulture)),
                CsvCell(r.PacketLossPct.ToString(CultureInfo.InvariantCulture)),
                CsvCell(r.GoogleDnsMs?.ToString(CultureInfo.InvariantCulture) ?? "-"),
                CsvCell(r.CloudflareDnsMs?.ToString(CultureInfo.InvariantCulture) ?? "-"),
                CsvCell(r.IspLocalDnsServer),
                CsvCell(r.IspLocalDnsMs?.ToString(CultureInfo.InvariantCulture) ?? "-"),
                CsvCell(r.DownloadMbps?.ToString(CultureInfo.InvariantCulture) ?? "-"),
                CsvCell(r.QualityGrade),
                CsvCell(r.Notes)));
        }

        var preamble = Encoding.UTF8.GetPreamble();
        var body = Encoding.UTF8.GetBytes(sb.ToString());
        var result = new byte[preamble.Length + body.Length];
        Buffer.BlockCopy(preamble, 0, result, 0, preamble.Length);
        Buffer.BlockCopy(body, 0, result, preamble.Length, body.Length);
        return result;
    }

    private static async Task<(double AvgMs, double MinMs, double MaxMs, double JitterMs, double PacketLossPct, string ErrorNote)> MeasurePingSeriesAsync(
        string host,
        int sampleCount,
        CancellationToken ct)
    {
        var rtts = new List<double>();
        var failed = 0;
        var lastErr = string.Empty;

        for (var i = 0; i < sampleCount; i++)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                using var ping = new Ping();
                var sw = Stopwatch.StartNew();
                var reply = await ping.SendPingAsync(host, 1500);
                sw.Stop();
                if (reply.Status == IPStatus.Success)
                {
                    var ms = reply.RoundtripTime > 0 ? reply.RoundtripTime : Math.Round(sw.Elapsed.TotalMilliseconds, 1);
                    rtts.Add(ms);
                }
                else
                {
                    failed++;
                    lastErr = $"Ping {reply.Status}";
                }
            }
            catch (Exception ex)
            {
                failed++;
                lastErr = $"Ping lỗi: {ex.Message}";
            }

            if (i + 1 < sampleCount)
            {
                await Task.Delay(120, ct);
            }
        }

        var lossPct = Math.Round(failed * 100.0 / sampleCount, 1);
        if (rtts.Count == 0)
        {
            return (0, 0, 0, 0, 100.0, string.IsNullOrEmpty(lastErr) ? "Mất 100% gói ICMP" : lastErr);
        }

        double jitter = 0;
        if (rtts.Count >= 2)
        {
            double diffSum = 0;
            for (var i = 1; i < rtts.Count; i++)
            {
                diffSum += Math.Abs(rtts[i] - rtts[i - 1]);
            }
            jitter = Math.Round(diffSum / (rtts.Count - 1), 2);
        }

        return (
            Math.Round(rtts.Average(), 2),
            Math.Round(rtts.Min(), 2),
            Math.Round(rtts.Max(), 2),
            jitter,
            lossPct,
            failed > 0 ? $"Rớt {failed}/{sampleCount} gói ICMP" : string.Empty
        );
    }

    private static async Task<double?> MeasureUdpDnsServerAsync(string dnsServerIp, string domain, CancellationToken ct)
    {
        if (!IPAddress.TryParse(dnsServerIp, out var serverAddr))
        {
            return null;
        }

        try
        {
            var txId = (ushort)Random.Shared.Next(1, 65535);
            var query = BuildDnsAQueryPacket(domain, txId);

            using var udp = new UdpClient(serverAddr.AddressFamily);
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(TimeSpan.FromMilliseconds(2000));

            var endpoint = new IPEndPoint(serverAddr, 53);
            var sw = Stopwatch.StartNew();
            await udp.SendAsync(query, endpoint, timeoutCts.Token);
            var response = await udp.ReceiveAsync(timeoutCts.Token);
            sw.Stop();

            if (response.Buffer.Length >= 12
                && response.Buffer[0] == (byte)(txId >> 8)
                && response.Buffer[1] == (byte)(txId & 0xFF))
            {
                return Math.Round(sw.Elapsed.TotalMilliseconds, 1);
            }
        }
        catch
        {
            // DNS server unreachable or UDP port 53 blocked.
        }

        return null;
    }

    private static byte[] BuildDnsAQueryPacket(string domain, ushort txId)
    {
        var cleanDomain = string.IsNullOrWhiteSpace(domain) ? "google.com" : domain.Trim().Trim('.');
        using var ms = new MemoryStream();
        ms.WriteByte((byte)(txId >> 8));
        ms.WriteByte((byte)(txId & 0xFF));
        // Standard query with Recursion Desired (0x0100), QDCOUNT = 1
        ms.Write(new byte[] { 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 });

        foreach (var label in cleanDomain.Split('.', StringSplitOptions.RemoveEmptyEntries))
        {
            var bytes = Encoding.ASCII.GetBytes(label);
            var len = Math.Min(bytes.Length, 63);
            ms.WriteByte((byte)len);
            ms.Write(bytes, 0, len);
        }

        // End of QNAME + QTYPE=A (1) + QCLASS=IN (1)
        ms.Write(new byte[] { 0x00, 0x00, 0x01, 0x00, 0x01 });
        return ms.ToArray();
    }

    private async Task<(double? Mbps, long Bytes, string Source, string ErrorNote)> MeasureDownloadSpeedAsync(
        string url,
        CancellationToken ct)
    {
        if (!Uri.TryCreate(url.Trim(), UriKind.Absolute, out var uri))
        {
            return (null, 0, url, "URL đo tốc độ không hợp lệ");
        }

        try
        {
            var client = _httpClientFactory.CreateClient();
            client.Timeout = TimeSpan.FromSeconds(10);

            using var req = new HttpRequestMessage(HttpMethod.Get, uri);
            req.Headers.UserAgent.ParseAdd("SchoolNetMonitor-SpeedProbe/1.0");
            using var resp = await client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct);
            if (!resp.IsSuccessStatusCode)
            {
                return (null, 0, uri.Host, $"SpeedTest HTTP {(int)resp.StatusCode}");
            }

            await using var bodyStream = await resp.Content.ReadAsStreamAsync(ct);
            var buffer = new byte[32768];
            long totalRead = 0;

            var sw = Stopwatch.StartNew();
            while (totalRead < MaxDownloadBytesCap)
            {
                var read = await bodyStream.ReadAsync(buffer, ct);
                if (read <= 0)
                {
                    break;
                }
                totalRead += read;
            }
            sw.Stop();

            if (totalRead < 1024 || sw.Elapsed.TotalSeconds < 0.005)
            {
                return (null, totalRead, uri.Host, "Dữ liệu tải thử quá nhỏ để tính tốc độ");
            }

            var mbps = Math.Round((totalRead * 8.0) / (sw.Elapsed.TotalSeconds * 1_000_000.0), 2);
            return (mbps, totalRead, uri.Host, string.Empty);
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Không đo được tốc độ tải từ {Url}", url);
            return (null, 0, uri.Host, $"SpeedTest lỗi: {ex.Message}");
        }
    }

    private static string ClassifyQuality(double lossPct, double avgLatencyMs, double jitterMs, double? downloadMbps)
    {
        if (lossPct >= 100) return "Mất kết nối";
        if (lossPct >= 5 || avgLatencyMs >= 150 || jitterMs >= 40 || (downloadMbps.HasValue && downloadMbps.Value < 5))
        {
            return "Kém";
        }
        if (lossPct > 0 || avgLatencyMs >= 70 || jitterMs >= 15 || (downloadMbps.HasValue && downloadMbps.Value < 20))
        {
            return "Trung bình";
        }
        return "Tốt";
    }

    private static double? AverageNullable(IEnumerable<double?> values)
    {
        var valid = values.Where(v => v.HasValue).Select(v => v!.Value).ToList();
        return valid.Count > 0 ? Math.Round(valid.Average(), 1) : null;
    }

    private static IspQualitySettings NormalizeSettings(IspQualitySettings s) => new()
    {
        Enabled = s.Enabled,
        IntervalMinutes = Math.Clamp(s.IntervalMinutes, 5, 240),
        PingHost = string.IsNullOrWhiteSpace(s.PingHost) ? "8.8.8.8" : s.PingHost.Trim(),
        PingSamplesCount = Math.Clamp(s.PingSamplesCount, 3, 10),
        DnsTestDomain = string.IsNullOrWhiteSpace(s.DnsTestDomain) ? "google.com" : s.DnsTestDomain.Trim(),
        EnableDownloadSpeedTest = s.EnableDownloadSpeedTest,
        SpeedTestUrl = string.IsNullOrWhiteSpace(s.SpeedTestUrl)
            ? "https://speed.cloudflare.com/__down?bytes=2000000"
            : s.SpeedTestUrl.Trim()
    };

    private static string CsvCell(string? value)
    {
        var safe = value ?? string.Empty;
        if (safe.Length > 1 && (safe[0] == '=' || safe[0] == '+' || safe[0] == '@' || safe[0] == '-'))
        {
            safe = "'" + safe;
        }
        return "\"" + safe.Replace("\"", "\"\"") + "\"";
    }
}
