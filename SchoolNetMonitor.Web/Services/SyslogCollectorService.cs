using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.SignalR;
using Microsoft.EntityFrameworkCore;
using SchoolNetMonitor.Web.Data;
using SchoolNetMonitor.Web.Hubs;
using SchoolNetMonitor.Web.Models;

namespace SchoolNetMonitor.Web.Services;

public class SyslogCollectorService : IDisposable
{
    private const int MaxStoredEvents = 5_000;
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(120);
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    private static readonly string[] FacilityNames =
    {
        "kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news",
        "uucp", "cron", "authpriv", "ftp", "ntp", "audit", "alert", "clock",
        "local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7"
    };

    private static readonly string[] SeverityNames =
    {
        "Emergency", "Alert", "Critical", "Error", "Warning", "Notice", "Info", "Debug"
    };

    private static readonly Regex Rfc5424Regex = new(
        @"^<(?<pri>\d{1,3})>1\s+(?<ts>\S+)\s+(?<host>\S+)\s+(?<app>\S+)\s+(?<proc>\S+)\s+(?<msgid>\S+)\s+(?<sd>-|(?:\[[^\]]*\])+)\s*(?<msg>.*)$",
        RegexOptions.Compiled | RegexOptions.Singleline,
        RegexTimeout);

    private static readonly Regex Rfc3164Regex = new(
        @"^<(?<pri>\d{1,3})>(?:(?<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+)?(?<host>[^\s:]+)?\s*(?:(?<app>[A-Za-z0-9_.\-\/]+)(?:\[\d+\])?:\s*)?(?<msg>.*)$",
        RegexOptions.Compiled | RegexOptions.Singleline,
        RegexTimeout);

    private static readonly (string RuleId, string Title, string Severity, Regex Pattern)[] IdsRules =
    {
        (
            "SYS-4001",
            "Đăng nhập thất bại / Nghi vấn Brute-Force SSH-Admin",
            "Critical",
            new Regex(@"(?:failed\s+password|authentication\s+failure|invalid\s+user|login\s+failed|account\s+locked|too\s+many\s+authentication\s+failures|bad\s+password)", RegexOptions.Compiled | RegexOptions.IgnoreCase, RegexTimeout)
        ),
        (
            "SYS-4002",
            "Tường lửa chặn truy cập / Nghi vấn Quét cổng hoặc Xâm nhập",
            "Warning",
            new Regex(@"(?:ufw\s+block|iptables.*drop|firewall.*(?:block|deny)|port\s*scan|syn\s*flood|dos\s+attack|intrusion\s+detected|drop\s+in=)", RegexOptions.Compiled | RegexOptions.IgnoreCase, RegexTimeout)
        ),
        (
            "SYS-4003",
            "Sự cố Liên kết / Định tuyến / Phần cứng Mạng (Switch-Router)",
            "Critical",
            new Regex(@"(?:link-3-updown|line\s+protocol.*down|interface.*(?:down|failed)|bgp.*(?:down|reset)|ospf.*(?:down|dead)|fan\s+fail|power\s+supply\s+fail|temperature\s+(?:high|critical))", RegexOptions.Compiled | RegexOptions.IgnoreCase, RegexTimeout)
        ),
        (
            "SYS-4004",
            "Leo thang đặc quyền / Thay đổi tài khoản quản trị (Sudo-Root)",
            "Critical",
            new Regex(@"(?:not\s+in\s+sudoers|su:\s*failed|privilege\s+escalation|useradd|usermod.*sudo|passwd.*root|unauthorized\s+root)", RegexOptions.Compiled | RegexOptions.IgnoreCase, RegexTimeout)
        ),
        (
            "SYS-4005",
            "Dấu hiệu tấn công Web/Proxy trong bản tin Syslog",
            "Critical",
            new Regex(@"(?:union\s+select|<\s*script|\.\./\.\./|tcp_denied|sqlmap|nikto|nmap\s+scripting)", RegexOptions.Compiled | RegexOptions.IgnoreCase, RegexTimeout)
        )
    };

    private readonly string _settingsPath;
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly IHubContext<MonitoringHub> _hubContext;
    private readonly TelegramAlertService _telegramService;
    private readonly ILogger<SyslogCollectorService> _logger;

    private readonly object _settingsLock = new();
    private readonly object _lifecycleLock = new();
    private readonly ConcurrentDictionary<string, DateTime> _alertCooldown = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, (long MinuteBucket, int Count)> _ipRateBuckets = new(StringComparer.OrdinalIgnoreCase);

    private SyslogSettings _settings;
    private UdpClient? _udpClient;
    private CancellationTokenSource? _cts;
    private Task? _receiveLoopTask;

    private bool _isListening;
    private int _activePort;
    private string _startedAtVn = "-";
    private string _lastError = string.Empty;
    private long _totalReceivedSession;
    private long _idsMatchedSession;
    private long _droppedRateLimitSession;
    private long _droppedWhitelistSession;
    private long _writesSincePrune;

    public event Action<SyslogEvent>? OnEventReceived;

    public SyslogCollectorService(
        IWebHostEnvironment env,
        IServiceScopeFactory scopeFactory,
        IHubContext<MonitoringHub> hubContext,
        TelegramAlertService telegramService,
        ILogger<SyslogCollectorService> logger)
    {
        var appData = Path.Combine(env.ContentRootPath, "App_Data");
        Directory.CreateDirectory(appData);
        _settingsPath = Path.Combine(appData, "syslog-settings.json");

        _scopeFactory = scopeFactory;
        _hubContext = hubContext;
        _telegramService = telegramService;
        _logger = logger;

        _settings = LoadSettings();
    }

    public SyslogSettings GetSettings()
    {
        lock (_settingsLock)
        {
            return new SyslogSettings
            {
                AutoStart = _settings.AutoStart,
                ListenPort = _settings.ListenPort,
                AlertTelegramOnHighSeverity = _settings.AlertTelegramOnHighSeverity,
                AlertMinSeverityCode = _settings.AlertMinSeverityCode,
                AlertCooldownSeconds = _settings.AlertCooldownSeconds,
                MaxEventsPerIpPerMinute = _settings.MaxEventsPerIpPerMinute <= 0 ? 120 : _settings.MaxEventsPerIpPerMinute,
                EnableIpWhitelist = _settings.EnableIpWhitelist,
                AllowedSourceIpsCsv = string.IsNullOrWhiteSpace(_settings.AllowedSourceIpsCsv) ? "127.0.0.1" : _settings.AllowedSourceIpsCsv
            };
        }
    }

    public SyslogRuntimeStatus GetRuntimeStatus()
    {
        lock (_lifecycleLock)
        {
            return new SyslogRuntimeStatus
            {
                IsListening = _isListening,
                ListenPort = _activePort > 0 ? _activePort : GetSettings().ListenPort,
                StartedAtVn = _startedAtVn,
                LastError = _lastError,
                TotalReceivedSession = Interlocked.Read(ref _totalReceivedSession),
                IdsMatchedSession = Interlocked.Read(ref _idsMatchedSession),
                DroppedRateLimitSession = Interlocked.Read(ref _droppedRateLimitSession),
                DroppedWhitelistSession = Interlocked.Read(ref _droppedWhitelistSession)
            };
        }
    }

    public (bool Success, string Message) Start()
    {
        lock (_lifecycleLock)
        {
            if (_isListening)
            {
                return (true, $"Bộ thu gom Syslog đang lắng nghe trên UDP :{_activePort}.");
            }

            var cfg = GetSettings();
            var port = Math.Clamp(cfg.ListenPort, 1, 65535);

            try
            {
                var udp = new UdpClient(new IPEndPoint(IPAddress.Any, port));
                udp.Client.ReceiveBufferSize = 1024 * 1024;

                var cts = new CancellationTokenSource();
                _udpClient = udp;
                _cts = cts;
                _isListening = true;
                _activePort = port;
                _startedAtVn = VietnamTimeHelper.Format(DateTime.UtcNow);
                _lastError = string.Empty;

                _receiveLoopTask = Task.Run(() => ReceiveLoopAsync(udp, cts.Token));
                _logger.LogInformation("SchoolNet Syslog Collector listening on UDP :{Port}", port);
                return (true, $"Đã bật trạm thu gom Syslog trên cổng UDP :{port}.");
            }
            catch (Exception ex)
            {
                _isListening = false;
                _activePort = 0;
                _lastError = $"Không mở được cổng UDP :{port} ({ex.Message}). Gợi ý: dùng cổng >= 1024 (như 5514) nếu không chạy quyền Administrator.";
                _logger.LogWarning(ex, "Không mở được cổng Syslog UDP :{Port}", port);
                return (false, _lastError);
            }
        }
    }

    public (bool Success, string Message) Stop()
    {
        Task? loopTask;
        lock (_lifecycleLock)
        {
            if (!_isListening && _udpClient == null)
            {
                return (true, "Bộ thu gom Syslog hiện đang dừng.");
            }

            _isListening = false;
            try { _cts?.Cancel(); } catch { }
            try { _udpClient?.Close(); } catch { }
            try { _udpClient?.Dispose(); } catch { }

            loopTask = _receiveLoopTask;
            _udpClient = null;
            _cts?.Dispose();
            _cts = null;
            _receiveLoopTask = null;
        }

        try
        {
            loopTask?.Wait(TimeSpan.FromSeconds(2));
        }
        catch
        {
            // Ignore shutdown wait
        }

        _logger.LogInformation("SchoolNet Syslog Collector stopped.");
        return (true, "Đã dừng bộ thu gom Syslog.");
    }

    public (bool Success, string Message) UpdateSettings(
        int listenPort,
        bool autoStart,
        bool alertTelegramOnHighSeverity,
        int alertMinSeverityCode,
        int alertCooldownSeconds,
        int maxEventsPerIpPerMinute = 120,
        bool enableIpWhitelist = false,
        string? allowedSourceIpsCsv = null)
    {
        bool needRestart;
        lock (_settingsLock)
        {
            var clampedPort = Math.Clamp(listenPort, 1, 65535);
            needRestart = _isListening && _settings.ListenPort != clampedPort;

            _settings.ListenPort = clampedPort;
            _settings.AutoStart = autoStart;
            _settings.AlertTelegramOnHighSeverity = alertTelegramOnHighSeverity;
            _settings.AlertMinSeverityCode = Math.Clamp(alertMinSeverityCode, 0, 7);
            _settings.AlertCooldownSeconds = Math.Clamp(alertCooldownSeconds, 5, 3600);
            _settings.MaxEventsPerIpPerMinute = Math.Clamp(maxEventsPerIpPerMinute, 10, 10000);
            _settings.EnableIpWhitelist = enableIpWhitelist;
            _settings.AllowedSourceIpsCsv = string.IsNullOrWhiteSpace(allowedSourceIpsCsv)
                ? "127.0.0.1"
                : allowedSourceIpsCsv.Trim();
            SaveSettingsLocked();
        }

        if (needRestart)
        {
            Stop();
            var res = Start();
            return res.Success
                ? (true, $"Đã lưu cấu hình và chuyển Syslog Collector sang cổng UDP :{listenPort}.")
                : (false, $"Đã lưu cấu hình nhưng không mở được cổng UDP :{listenPort}: {res.Message}");
        }

        return (true, "Đã lưu cấu hình Syslog Collector.");
    }

    public async Task<(bool Success, string Message)> SendRealUdpSelfTestAsync(string preset, CancellationToken ct = default)
    {
        var status = GetRuntimeStatus();
        if (!status.IsListening)
        {
            return (false, "Trạm Syslog đang dừng. Vui lòng bật Syslog Collector trước khi gửi gói kiểm thử.");
        }

        var nowIso = VietnamTimeHelper.NowVietnam().ToString("yyyy-MM-ddTHH:mm:sszzz", CultureInfo.InvariantCulture);
        var nowBsd = VietnamTimeHelper.NowVietnam().ToString("MMM dd HH:mm:ss", CultureInfo.InvariantCulture);

        var (label, payload) = (preset ?? "ssh").ToLowerInvariant() switch
        {
            "linkdown" => (
                "Switch Cisco Link-Down (RFC 3164)",
                $"<187>{nowBsd} core-switch-lab-a1 %LINK-3-UPDOWN: Interface GigabitEthernet0/12, changed state to down (line protocol down)"
            ),
            "firewall" => (
                "Firewall Block / Port Scan (RFC 5424)",
                $"<132>1 {nowIso} campus-fw-01 kernel - - - [UFW BLOCK] IN=eth0 SRC=192.168.10.88 DST=192.168.10.1 PROTO=TCP DPT=22 SYN Port Scan detected"
            ),
            "info" => (
                "Bản tin Thông tin Bình thường (RFC 5424)",
                $"<134>1 {nowIso} school-dhcp-01 dhcpd 4120 - - DHCPACK on 192.168.1.45 to client workstation-lab02"
            ),
            _ => (
                "SSH Brute-Force / Login Failed (RFC 3164)",
                $"<34>{nowBsd} school-linux-srv sshd[2481]: Failed password for invalid user admin from 10.20.30.99 port 51422 ssh2"
            )
        };

        try
        {
            using var sender = new UdpClient();
            var bytes = Encoding.UTF8.GetBytes(payload);
            await sender.SendAsync(bytes, bytes.Length, new IPEndPoint(IPAddress.Loopback, status.ListenPort));
            // Give listener a brief moment to persist to SQLite before redirecting
            await Task.Delay(120, ct);
            return (true, $"Đã gửi thật 1 gói UDP ({bytes.Length} bytes) [{label}] tới 127.0.0.1:{status.ListenPort}!");
        }
        catch (Exception ex)
        {
            return (false, $"Lỗi gửi gói UDP kiểm thử: {ex.Message}");
        }
    }

    public byte[] BuildCsvBytes(List<SyslogEvent> events)
    {
        var sb = new StringBuilder();
        sb.AppendLine("Id,ReceivedAt_VN,SourceIp,Hostname,AppName,Format,Facility,SeverityCode,SeverityName,IdsRuleId,IdsAlertTitle,Message");
        foreach (var e in events)
        {
            sb.AppendLine(string.Join(",",
                CsvCell(e.Id.ToString(CultureInfo.InvariantCulture)),
                CsvCell(e.ReceivedAtVn),
                CsvCell(e.SourceIp),
                CsvCell(e.Hostname),
                CsvCell(e.AppName),
                CsvCell(e.Format),
                CsvCell(e.FacilityName),
                CsvCell(e.SeverityCode.ToString(CultureInfo.InvariantCulture)),
                CsvCell(e.SeverityName),
                CsvCell(e.IdsRuleId),
                CsvCell(e.IdsAlertTitle),
                CsvCell(e.Message)));
        }

        var preamble = Encoding.UTF8.GetPreamble();
        var body = Encoding.UTF8.GetBytes(sb.ToString());
        var result = new byte[preamble.Length + body.Length];
        Buffer.BlockCopy(preamble, 0, result, 0, preamble.Length);
        Buffer.BlockCopy(body, 0, result, preamble.Length, body.Length);
        return result;
    }

    private async Task ReceiveLoopAsync(UdpClient udp, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var result = await udp.ReceiveAsync(ct);
                if (result.Buffer.Length == 0)
                {
                    continue;
                }

                var srcIp = result.RemoteEndPoint.Address.MapToIPv4().ToString();
                if (!IsAllowedAndWithinRateLimit(srcIp))
                {
                    continue;
                }

                var raw = Encoding.UTF8.GetString(result.Buffer).Trim('\0', '\r', '\n', ' ');
                if (string.IsNullOrWhiteSpace(raw))
                {
                    continue;
                }

                var ev = ParseSyslogDatagram(raw, srcIp, result.RemoteEndPoint.Port);
                await PersistAndDispatchAsync(ev, ct);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (SocketException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "Lỗi nhận gói UDP Syslog.");
                await Task.Delay(80, ct);
            }
        }
    }

    public static SyslogEvent ParseSyslogDatagram(string rawPayload, string sourceIp, int sourcePort)
    {
        var nowUtc = DateTime.UtcNow;
        var ev = new SyslogEvent
        {
            ReceivedAtUtc = nowUtc,
            ReceivedAtVn = VietnamTimeHelper.Format(nowUtc),
            SourceIp = sourceIp,
            SourcePort = sourcePort,
            Hostname = sourceIp,
            AppName = "syslog",
            FacilityCode = 1,
            FacilityName = "user",
            SeverityCode = 6,
            SeverityName = "Info",
            Format = "RAW",
            Message = Truncate(rawPayload, 2000),
            RawPayload = Truncate(rawPayload, 2000)
        };

        var m5424 = Rfc5424Regex.Match(rawPayload);
        if (m5424.Success)
        {
            ApplyPriority(ev, m5424.Groups["pri"].Value);
            ev.Format = "RFC5424";
            var host = m5424.Groups["host"].Value;
            var app = m5424.Groups["app"].Value;
            ev.Hostname = string.IsNullOrWhiteSpace(host) || host == "-" ? sourceIp : Truncate(host, 120);
            ev.AppName = string.IsNullOrWhiteSpace(app) || app == "-" ? "syslog" : Truncate(app, 80);
            ev.Message = Truncate(m5424.Groups["msg"].Value.Trim(), 2000);
        }
        else
        {
            var m3164 = Rfc3164Regex.Match(rawPayload);
            if (m3164.Success)
            {
                ApplyPriority(ev, m3164.Groups["pri"].Value);
                ev.Format = "RFC3164";
                var host = m3164.Groups["host"].Value.Trim();
                var app = m3164.Groups["app"].Value.Trim();
                var msg = m3164.Groups["msg"].Value.Trim();

                if (!string.IsNullOrWhiteSpace(host))
                {
                    ev.Hostname = Truncate(host, 120);
                }
                if (!string.IsNullOrWhiteSpace(app))
                {
                    ev.AppName = Truncate(app, 80);
                }
                if (!string.IsNullOrWhiteSpace(msg))
                {
                    ev.Message = Truncate(msg, 2000);
                }
            }
        }

        EvaluateIdsRules(ev);
        return ev;
    }

    private bool IsAllowedAndWithinRateLimit(string srcIp)
    {
        var cfg = GetSettings();

        // 1) Kiểm tra IP Whitelist (luôn cho phép 127.0.0.1 để nút tự kiểm thử nội bộ hoạt động)
        if (cfg.EnableIpWhitelist && !string.Equals(srcIp, "127.0.0.1", StringComparison.Ordinal))
        {
            var rules = (cfg.AllowedSourceIpsCsv ?? string.Empty)
                .Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

            var allowed = rules.Any(r =>
                string.Equals(srcIp, r, StringComparison.OrdinalIgnoreCase)
                || (r.EndsWith('.') && srcIp.StartsWith(r, StringComparison.OrdinalIgnoreCase))
                || (r.EndsWith('*') && srcIp.StartsWith(r.TrimEnd('*'), StringComparison.OrdinalIgnoreCase)));

            if (!allowed)
            {
                Interlocked.Increment(ref _droppedWhitelistSession);
                return false;
            }
        }

        // 2) Chống UDP Flood / Spam theo từng IP nguồn (giới hạn gói/phút)
        var maxPerMin = Math.Clamp(cfg.MaxEventsPerIpPerMinute, 10, 10000);
        var currentMinute = DateTime.UtcNow.Ticks / TimeSpan.TicksPerMinute;
        var updated = _ipRateBuckets.AddOrUpdate(
            srcIp,
            _ => (currentMinute, 1),
            (_, prev) => prev.MinuteBucket == currentMinute ? (currentMinute, prev.Count + 1) : (currentMinute, 1));

        if (updated.Count > maxPerMin)
        {
            Interlocked.Increment(ref _droppedRateLimitSession);
            return false;
        }

        if (_ipRateBuckets.Count > 512)
        {
            foreach (var kv in _ipRateBuckets)
            {
                if (kv.Value.MinuteBucket < currentMinute - 1)
                {
                    _ipRateBuckets.TryRemove(kv.Key, out _);
                }
            }
        }

        return true;
    }

    private static void ApplyPriority(SyslogEvent ev, string priText)
    {
        if (!int.TryParse(priText, NumberStyles.Integer, CultureInfo.InvariantCulture, out var pri) || pri < 0)
        {
            return;
        }

        var facility = pri / 8;
        var severity = pri % 8;
        ev.FacilityCode = facility;
        ev.FacilityName = facility >= 0 && facility < FacilityNames.Length ? FacilityNames[facility] : $"fac{facility}";
        ev.SeverityCode = severity;
        ev.SeverityName = severity >= 0 && severity < SeverityNames.Length ? SeverityNames[severity] : "Info";
    }

    private static void EvaluateIdsRules(SyslogEvent ev)
    {
        var inspectText = $"{ev.AppName} {ev.Message}";
        foreach (var rule in IdsRules)
        {
            try
            {
                if (rule.Pattern.IsMatch(inspectText))
                {
                    ev.IdsRuleId = rule.RuleId;
                    ev.IdsAlertTitle = rule.Title;
                    ev.IdsSeverity = rule.Severity;
                    return;
                }
            }
            catch (RegexMatchTimeoutException)
            {
                // Skip regex timeout
            }
        }

        if (ev.SeverityCode <= 2)
        {
            ev.IdsRuleId = "SYS-4006";
            ev.IdsAlertTitle = $"Sự kiện Hệ thống Mức độ Nghiêm trọng ({ev.SeverityName})";
            ev.IdsSeverity = "Critical";
        }
    }

    private async Task PersistAndDispatchAsync(SyslogEvent ev, CancellationToken ct)
    {
        Interlocked.Increment(ref _totalReceivedSession);
        if (!string.IsNullOrEmpty(ev.IdsRuleId))
        {
            Interlocked.Increment(ref _idsMatchedSession);
        }

        try
        {
            using var scope = _scopeFactory.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
            db.SyslogEvents.Add(ev);
            await db.SaveChangesAsync(ct);

            var writes = Interlocked.Increment(ref _writesSincePrune);
            if (writes % 100 == 0)
            {
                var total = await db.SyslogEvents.CountAsync(ct);
                if (total > MaxStoredEvents)
                {
                    var overflow = total - MaxStoredEvents;
                    var oldest = await db.SyslogEvents
                        .OrderBy(e => e.Id)
                        .Take(overflow)
                        .ToListAsync(ct);
                    db.SyslogEvents.RemoveRange(oldest);
                    await db.SaveChangesAsync(ct);
                }
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Không lưu được SyslogEvent vào SQLite.");
        }

        try
        {
            var handlers = OnEventReceived;
            if (handlers != null)
            {
                foreach (var d in handlers.GetInvocationList())
                {
                    try { ((Action<SyslogEvent>)d).Invoke(ev); } catch { }
                }
            }
        }
        catch { }

        try
        {
            await _hubContext.Clients.All.SendAsync("ReceiveSyslogEvent", new
            {
                id = ev.Id,
                receivedAtVn = ev.ReceivedAtVn,
                sourceIp = ev.SourceIp,
                hostname = ev.Hostname,
                appName = ev.AppName,
                format = ev.Format,
                facilityName = ev.FacilityName,
                severityCode = ev.SeverityCode,
                severityName = ev.SeverityName,
                message = ev.Message,
                idsRuleId = ev.IdsRuleId,
                idsAlertTitle = ev.IdsAlertTitle,
                idsSeverity = ev.IdsSeverity
            }, ct);
        }
        catch
        {
            // Ignore SignalR broadcast errors
        }

        var cfg = GetSettings();
        if (cfg.AlertTelegramOnHighSeverity
            && (ev.SeverityCode <= cfg.AlertMinSeverityCode || !string.IsNullOrEmpty(ev.IdsRuleId)))
        {
            var key = $"{ev.SourceIp}|{(string.IsNullOrEmpty(ev.IdsRuleId) ? ev.SeverityName : ev.IdsRuleId)}";
            var now = DateTime.UtcNow;
            if (!_alertCooldown.TryGetValue(key, out var lastSent)
                || (now - lastSent).TotalSeconds >= cfg.AlertCooldownSeconds)
            {
                _alertCooldown[key] = now;
                _ = Task.Run(async () =>
                {
                    try
                    {
                        var sev = ev.SeverityCode <= 2 || ev.IdsSeverity == "Critical" ? "Critical" : "Warning";
                        var title = !string.IsNullOrEmpty(ev.IdsRuleId)
                            ? $"[{ev.IdsRuleId}] {ev.IdsAlertTitle}"
                            : $"Syslog mức {ev.SeverityName} từ {ev.AppName}";
                        await _telegramService.NotifySecurityModuleAlertAsync(
                            category: "Syslog SIEM Real-time",
                            severity: sev,
                            targetName: $"{ev.Hostname} ({ev.SourceIp})",
                            title: title,
                            details: Truncate(ev.Message, 280),
                            ct: CancellationToken.None);
                    }
                    catch
                    {
                        // Ignore background Telegram errors
                    }
                });
            }
        }
    }

    private SyslogSettings LoadSettings()
    {
        try
        {
            if (File.Exists(_settingsPath))
            {
                var json = File.ReadAllText(_settingsPath, Encoding.UTF8);
                var parsed = JsonSerializer.Deserialize<SyslogSettings>(json);
                if (parsed != null)
                {
                    return parsed;
                }
            }
        }
        catch
        {
            // Fall back to defaults
        }

        var defaults = new SyslogSettings();
        try
        {
            File.WriteAllText(_settingsPath, JsonSerializer.Serialize(defaults, JsonOptions), Encoding.UTF8);
        }
        catch
        {
            // Ignore
        }
        return defaults;
    }

    private void SaveSettingsLocked()
    {
        try
        {
            File.WriteAllText(_settingsPath, JsonSerializer.Serialize(_settings, JsonOptions), Encoding.UTF8);
        }
        catch
        {
            // Ignore
        }
    }

    private static string Truncate(string? s, int maxLen)
    {
        if (string.IsNullOrEmpty(s)) return string.Empty;
        return s.Length <= maxLen ? s : s[..maxLen];
    }

    private static string CsvCell(string? value)
    {
        var s = value ?? string.Empty;
        if (s.Contains(',') || s.Contains('"') || s.Contains('\n') || s.Contains('\r'))
        {
            return "\"" + s.Replace("\"", "\"\"") + "\"";
        }
        return s;
    }

    public void Dispose()
    {
        Stop();
    }
}
