using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using SchoolNetMonitor.Web.Models;

namespace SchoolNetMonitor.Web.Services;

public class SchoolNetProxyService : IDisposable
{
    private const int MaxHeaderBytes = 64 * 1024;
    private const int MaxRecentLogs = 300;
    private const long MaxSquidLogBytes = 10 * 1024 * 1024;
    private const int MaxConcurrentConnections = 128;

    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    private readonly string _settingsPath;
    private readonly string _squidLogPath;
    private readonly TelegramAlertService _telegramService;
    private readonly RealNetworkInspectorService _inspector;
    private readonly ILogger<SchoolNetProxyService> _logger;

    private readonly object _settingsLock = new();
    private readonly object _lifecycleLock = new();
    private readonly object _squidLogLock = new();
    private readonly object _statsLock = new();
    private readonly SemaphoreSlim _connSemaphore = new(MaxConcurrentConnections, MaxConcurrentConnections);
    private readonly ConcurrentDictionary<string, DateTime> _blockAlertCooldown = new(StringComparer.OrdinalIgnoreCase);

    private ProxyServerSettings _settings;
    private TcpListener? _listener;
    private CancellationTokenSource? _listenerCts;
    private Task? _acceptLoopTask;

    private bool _isRunning;
    private string _listenEndpoint = "-";
    private string _startedAtVn = "-";
    private string _lastError = string.Empty;
    private int _activeTunnels;
    private long _nextLogId;
    private long _totalRequests;
    private long _allowedRequests;
    private long _blockedRequests;
    private long _errorRequests;
    private long _totalBytesTransferred;

    private readonly LinkedList<ProxyRequestLogItem> _recentRequests = new();
    private readonly Dictionary<string, (int Total, int Blocked, long Bytes)> _domainStats = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, (int Total, int Blocked, long Bytes)> _clientStats = new(StringComparer.OrdinalIgnoreCase);

    public SchoolNetProxyService(
        IWebHostEnvironment env,
        TelegramAlertService telegramService,
        RealNetworkInspectorService inspector,
        ILogger<SchoolNetProxyService> logger)
    {
        var appDataDir = Path.Combine(env.ContentRootPath, "App_Data");
        var logsDir = Path.Combine(appDataDir, "logs");
        Directory.CreateDirectory(appDataDir);
        Directory.CreateDirectory(logsDir);

        _settingsPath = Path.Combine(appDataDir, "proxy-server-settings.json");
        _squidLogPath = Path.Combine(logsDir, "schoolnet-proxy.log");
        _telegramService = telegramService;
        _inspector = inspector;
        _logger = logger;

        _settings = LoadSettings();
    }

    public string SquidLogPath => _squidLogPath;

    public ProxyServerSettings GetSettings()
    {
        lock (_settingsLock)
        {
            return CloneSettings(_settings);
        }
    }

    public ProxyRuntimeSnapshot GetRuntimeSnapshot()
    {
        long squidSize = 0;
        try
        {
            if (File.Exists(_squidLogPath))
            {
                squidSize = new FileInfo(_squidLogPath).Length;
            }
        }
        catch
        {
            // Ignore file stat error
        }

        lock (_statsLock)
        {
            return new ProxyRuntimeSnapshot
            {
                IsRunning = _isRunning,
                ListenEndpoint = _listenEndpoint,
                StartedAtVn = _startedAtVn,
                LastError = _lastError,
                ActiveTunnels = Volatile.Read(ref _activeTunnels),
                TotalRequests = Interlocked.Read(ref _totalRequests),
                AllowedRequests = Interlocked.Read(ref _allowedRequests),
                BlockedRequests = Interlocked.Read(ref _blockedRequests),
                ErrorRequests = Interlocked.Read(ref _errorRequests),
                TotalBytesTransferred = Interlocked.Read(ref _totalBytesTransferred),
                SquidLogPath = _squidLogPath,
                SquidLogSizeBytes = squidSize,
                TopDomains = _domainStats
                    .Select(kv => new ProxyDomainStat
                    {
                        Domain = kv.Key,
                        TotalRequests = kv.Value.Total,
                        BlockedRequests = kv.Value.Blocked,
                        TotalBytes = kv.Value.Bytes
                    })
                    .OrderByDescending(d => d.TotalRequests)
                    .ThenByDescending(d => d.TotalBytes)
                    .Take(12)
                    .ToList(),
                TopClients = _clientStats
                    .Select(kv => new ProxyClientStat
                    {
                        ClientIp = kv.Key,
                        TotalRequests = kv.Value.Total,
                        BlockedRequests = kv.Value.Blocked,
                        TotalBytes = kv.Value.Bytes
                    })
                    .OrderByDescending(c => c.TotalRequests)
                    .Take(10)
                    .ToList(),
                RecentRequests = _recentRequests.Take(120).ToList()
            };
        }
    }

    public (bool Success, string Message) Start()
    {
        lock (_lifecycleLock)
        {
            if (_isRunning)
            {
                return (true, $"SchoolNet Proxy đang chạy tại {_listenEndpoint}.");
            }

            var cfg = GetSettings();
            var port = Math.Clamp(cfg.ListenPort, 1024, 65535);
            var bindIp = cfg.BindAllInterfaces ? IPAddress.Any : IPAddress.Loopback;

            try
            {
                var listener = new TcpListener(bindIp, port);
                listener.Server.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
                listener.Start();

                var cts = new CancellationTokenSource();
                _listener = listener;
                _listenerCts = cts;
                _isRunning = true;
                _listenEndpoint = $"{(cfg.BindAllInterfaces ? "0.0.0.0" : "127.0.0.1")}:{port}";
                _startedAtVn = VietnamTimeHelper.Format(DateTime.UtcNow);
                _lastError = string.Empty;

                _acceptLoopTask = Task.Run(() => AcceptLoopAsync(listener, cts.Token));
                _logger.LogInformation("SchoolNet Forward Proxy started on {Endpoint}", _listenEndpoint);
                return (true, $"Đã bật SchoolNet Forward Proxy trên cổng {port} ({_listenEndpoint}).");
            }
            catch (Exception ex)
            {
                _isRunning = false;
                _listenEndpoint = "-";
                _lastError = $"Không thể mở cổng {port}: {ex.Message}";
                _logger.LogWarning(ex, "Không thể bật SchoolNet Forward Proxy trên cổng {Port}", port);
                return (false, _lastError);
            }
        }
    }

    public (bool Success, string Message) Stop()
    {
        Task? acceptTask;
        lock (_lifecycleLock)
        {
            if (!_isRunning && _listener == null)
            {
                return (true, "Proxy hiện đang dừng.");
            }

            _isRunning = false;
            _listenEndpoint = "-";
            try
            {
                _listenerCts?.Cancel();
            }
            catch
            {
                // Ignore
            }

            try
            {
                _listener?.Stop();
            }
            catch
            {
                // Ignore
            }

            acceptTask = _acceptLoopTask;
            _listener = null;
            _listenerCts?.Dispose();
            _listenerCts = null;
            _acceptLoopTask = null;
        }

        try
        {
            acceptTask?.Wait(TimeSpan.FromSeconds(2));
        }
        catch
        {
            // Ignore shutdown cancellation
        }

        _logger.LogInformation("SchoolNet Forward Proxy stopped.");
        return (true, "Đã dừng SchoolNet Forward Proxy.");
    }

    public (bool Success, string Message) UpdateSettings(
        int listenPort,
        bool bindAllInterfaces,
        bool autoStart,
        bool examModeEnabled,
        bool enableViaHeader,
        bool enableXForwardedFor,
        bool alertTelegramOnBlock,
        int cooldownSeconds)
    {
        bool needRestart;
        bool wasRunning;

        lock (_settingsLock)
        {
            var clampedPort = Math.Clamp(listenPort, 1024, 65535);
            wasRunning = _isRunning;
            needRestart = wasRunning && (_settings.ListenPort != clampedPort || _settings.BindAllInterfaces != bindAllInterfaces);

            _settings.ListenPort = clampedPort;
            _settings.BindAllInterfaces = bindAllInterfaces;
            _settings.AutoStart = autoStart;
            _settings.ExamModeEnabled = examModeEnabled;
            _settings.EnableViaHeader = enableViaHeader;
            _settings.EnableXForwardedFor = enableXForwardedFor;
            _settings.AlertTelegramOnBlock = alertTelegramOnBlock;
            _settings.BlockAlertCooldownSeconds = Math.Clamp(cooldownSeconds, 5, 3600);
            SaveSettingsLocked();
        }

        if (needRestart)
        {
            Stop();
            var res = Start();
            return res.Success
                ? (true, $"Đã lưu cấu hình và khởi động lại Proxy trên cổng {listenPort}.")
                : (false, $"Đã lưu cấu hình nhưng không khởi động lại được Proxy: {res.Message}");
        }

        return (true, "Đã lưu cấu hình SchoolNet Forward Proxy.");
    }

    public (bool Enabled, string Message) ToggleExamMode()
    {
        bool newState;
        lock (_settingsLock)
        {
            _settings.ExamModeEnabled = !_settings.ExamModeEnabled;
            newState = _settings.ExamModeEnabled;
            SaveSettingsLocked();
        }

        return (newState, newState
            ? "Đã BẬT Chế độ Phòng thi: toàn bộ nhóm tên miền mạng xã hội, AI & giải trí sẽ bị chặn ngay lập tức!"
            : "Đã TẮT Chế độ Phòng thi: chỉ giữ lại các luật chặn thường trực.");
    }

    public (bool Success, string Message) AddRule(string domainPattern, string category, string reason, bool isExamRule)
    {
        var normalized = NormalizeDomainPattern(domainPattern);
        if (string.IsNullOrWhiteSpace(normalized) || !normalized.Contains('.'))
        {
            return (false, "Tên miền không hợp lệ. Ví dụ đúng: facebook.com, chatgpt.com hoặc tiktok.com");
        }

        lock (_settingsLock)
        {
            if (_settings.Rules.Any(r => r.DomainPattern.Equals(normalized, StringComparison.OrdinalIgnoreCase)))
            {
                return (false, $"Tên miền '{normalized}' đã có trong danh sách luật.");
            }

            _settings.Rules.Insert(0, new ProxyRuleItem
            {
                Id = Guid.NewGuid().ToString("N")[..8],
                DomainPattern = normalized,
                Category = string.IsNullOrWhiteSpace(category) ? "Tùy chỉnh" : category.Trim(),
                Reason = string.IsNullOrWhiteSpace(reason)
                    ? (isExamRule ? "Chặn trong Chế độ Phòng thi" : "Chặn theo chính sách mạng nhà trường")
                    : reason.Trim(),
                IsExamRule = isExamRule,
                Enabled = true,
                CreatedAtVn = VietnamTimeHelper.Format(DateTime.UtcNow)
            });

            SaveSettingsLocked();
        }

        return (true, $"Đã thêm luật chặn tên miền '{normalized}'.");
    }

    public bool ToggleRule(string id)
    {
        lock (_settingsLock)
        {
            var rule = _settings.Rules.FirstOrDefault(r => r.Id == id);
            if (rule == null)
            {
                return false;
            }

            rule.Enabled = !rule.Enabled;
            SaveSettingsLocked();
            return true;
        }
    }

    public bool DeleteRule(string id)
    {
        lock (_settingsLock)
        {
            var removed = _settings.Rules.RemoveAll(r => r.Id == id);
            if (removed > 0)
            {
                SaveSettingsLocked();
                return true;
            }
            return false;
        }
    }

    public void ClearStatsAndSquidLog()
    {
        lock (_statsLock)
        {
            _recentRequests.Clear();
            _domainStats.Clear();
            _clientStats.Clear();
            Interlocked.Exchange(ref _totalRequests, 0);
            Interlocked.Exchange(ref _allowedRequests, 0);
            Interlocked.Exchange(ref _blockedRequests, 0);
            Interlocked.Exchange(ref _errorRequests, 0);
            Interlocked.Exchange(ref _totalBytesTransferred, 0);
        }

        lock (_squidLogLock)
        {
            try
            {
                if (File.Exists(_squidLogPath))
                {
                    File.WriteAllText(_squidLogPath, string.Empty, Encoding.UTF8);
                }
            }
            catch
            {
                // Ignore
            }
        }
    }

    public byte[] BuildCsvBytes()
    {
        var snap = GetRuntimeSnapshot();
        var sb = new StringBuilder();
        sb.AppendLine("Timestamp_VN,ClientIP,Method,Host,Port,Action,SquidTag,StatusCode,Bytes,ElapsedMs,TargetUrl,Reason");
        foreach (var r in snap.RecentRequests)
        {
            sb.AppendLine(string.Join(",",
                CsvCell(r.TimestampVn),
                CsvCell(r.ClientIp),
                CsvCell(r.Method),
                CsvCell(r.Host),
                CsvCell(r.Port.ToString(CultureInfo.InvariantCulture)),
                CsvCell(r.Action),
                CsvCell(r.SquidTag),
                CsvCell(r.StatusCode.ToString(CultureInfo.InvariantCulture)),
                CsvCell(r.BytesTransferred.ToString(CultureInfo.InvariantCulture)),
                CsvCell(r.ElapsedMs.ToString(CultureInfo.InvariantCulture)),
                CsvCell(r.TargetUrl),
                CsvCell(r.RuleReason)));
        }

        var preamble = Encoding.UTF8.GetPreamble();
        var body = Encoding.UTF8.GetBytes(sb.ToString());
        var bytes = new byte[preamble.Length + body.Length];
        Buffer.BlockCopy(preamble, 0, bytes, 0, preamble.Length);
        Buffer.BlockCopy(body, 0, bytes, preamble.Length, body.Length);
        return bytes;
    }

    private async Task AcceptLoopAsync(TcpListener listener, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            TcpClient? client = null;
            try
            {
                client = await listener.AcceptTcpClientAsync(ct);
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
                _logger.LogDebug(ex, "AcceptTcpClient error in SchoolNetProxyService");
                await Task.Delay(50, ct);
                continue;
            }

            _ = Task.Run(() => HandleClientConnectionAsync(client, ct), ct);
        }
    }

    private async Task HandleClientConnectionAsync(TcpClient client, CancellationToken ct)
    {
        var acquired = false;
        var sw = Stopwatch.StartNew();
        var clientIp = (client.Client.RemoteEndPoint as IPEndPoint)?.Address.MapToIPv4().ToString() ?? "unknown";

        try
        {
            acquired = await _connSemaphore.WaitAsync(TimeSpan.FromSeconds(2), ct);
            if (!acquired)
            {
                return;
            }

            Interlocked.Increment(ref _activeTunnels);
            client.NoDelay = true;
            client.ReceiveTimeout = 15_000;
            client.SendTimeout = 15_000;

            await using var clientStream = client.GetStream();
            var (headerBytes, initialBodyBytes) = await ReadHttpHeaderBlockAsync(clientStream, ct);
            if (headerBytes == null || headerBytes.Length == 0)
            {
                return;
            }

            var headerText = Encoding.Latin1.GetString(headerBytes);
            var lines = headerText.Split("\r\n", StringSplitOptions.None);
            if (lines.Length == 0 || string.IsNullOrWhiteSpace(lines[0]))
            {
                return;
            }

            var requestParts = lines[0].Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (requestParts.Length < 2)
            {
                return;
            }

            var method = requestParts[0].ToUpperInvariant();
            var rawTarget = requestParts[1];
            var httpVersion = requestParts.Length >= 3 ? requestParts[2] : "HTTP/1.1";

            var headers = new List<(string Name, string Value)>();
            string? hostHeader = null;
            long contentLength = 0;

            for (var i = 1; i < lines.Length; i++)
            {
                var line = lines[i];
                if (string.IsNullOrEmpty(line))
                {
                    break;
                }

                var colon = line.IndexOf(':');
                if (colon <= 0)
                {
                    continue;
                }

                var name = line[..colon].Trim();
                var value = line[(colon + 1)..].Trim();
                headers.Add((name, value));

                if (name.Equals("Host", StringComparison.OrdinalIgnoreCase))
                {
                    hostHeader = value;
                }
                else if (name.Equals("Content-Length", StringComparison.OrdinalIgnoreCase)
                         && long.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsedLen))
                {
                    contentLength = Math.Max(0, parsedLen);
                }
            }

            var cfg = GetSettings();

            if (method == "CONNECT")
            {
                var (host, port) = ParseHostPort(rawTarget, 443);
                if (string.IsNullOrWhiteSpace(host))
                {
                    await WritePlainResponseAsync(clientStream, 400, "Bad Request", "Invalid CONNECT host.", ct);
                    return;
                }

                if (IsSelfLoopTarget(host, port, cfg.ListenPort))
                {
                    await WritePlainResponseAsync(clientStream, 403, "Forbidden", "Proxy loop detected.", ct);
                    RecordRequest(clientIp, method, host, port, rawTarget, "BLOCK", "TCP_DENIED", 403, 0, sw.ElapsedMilliseconds, "Chặn vòng lặp Proxy nội bộ");
                    return;
                }

                var blockedRule = MatchBlockRule(host, cfg);
                if (blockedRule != null)
                {
                    var reason = $"{blockedRule.Category}: {blockedRule.Reason}";
                    await WriteBlockedConnectResponseAsync(clientStream, host, reason, ct);
                    RecordRequest(clientIp, method, host, port, rawTarget, "BLOCK", "TCP_DENIED", 403, 0, sw.ElapsedMilliseconds, reason);
                    MaybeSendBlockTelegramAlert(cfg, clientIp, host, method, reason);
                    return;
                }

                await HandleHttpsConnectTunnelAsync(clientStream, clientIp, host, port, rawTarget, sw, ct);
                return;
            }

            // Plain HTTP Forward Proxy Request
            var (httpHost, httpPort, originPath, fullUrl) = ParseHttpForwardTarget(rawTarget, hostHeader);
            if (string.IsNullOrWhiteSpace(httpHost))
            {
                await WritePlainResponseAsync(clientStream, 400, "Bad Request", "Missing target Host header.", ct);
                return;
            }

            if (IsSelfLoopTarget(httpHost, httpPort, cfg.ListenPort))
            {
                await WritePlainResponseAsync(clientStream, 403, "Forbidden", "Proxy loop detected.", ct);
                RecordRequest(clientIp, method, httpHost, httpPort, fullUrl, "BLOCK", "TCP_DENIED", 403, 0, sw.ElapsedMilliseconds, "Chặn vòng lặp Proxy nội bộ");
                return;
            }

            var httpBlockedRule = MatchBlockRule(httpHost, cfg);
            if (httpBlockedRule != null)
            {
                var reason = $"{httpBlockedRule.Category}: {httpBlockedRule.Reason}";
                var htmlBytes = await WriteBlockedHtmlPageAsync(clientStream, httpHost, reason, cfg.ExamModeEnabled, ct);
                RecordRequest(clientIp, method, httpHost, httpPort, fullUrl, "BLOCK", "TCP_DENIED", 403, htmlBytes, sw.ElapsedMilliseconds, reason);
                MaybeSendBlockTelegramAlert(cfg, clientIp, httpHost, method, reason);
                return;
            }

            await HandlePlainHttpForwardAsync(
                clientStream,
                clientIp,
                method,
                httpVersion,
                httpHost,
                httpPort,
                originPath,
                fullUrl,
                headers,
                initialBodyBytes,
                contentLength,
                cfg,
                sw,
                ct);
        }
        catch (OperationCanceledException)
        {
            // Normal stop / timeout
        }
        catch (IOException)
        {
            // Client closed connection early
        }
        catch (SocketException)
        {
            // Connection reset
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "SchoolNetProxy connection error from {ClientIp}", clientIp);
        }
        finally
        {
            if (acquired)
            {
                Interlocked.Decrement(ref _activeTunnels);
                _connSemaphore.Release();
            }

            try
            {
                client.Dispose();
            }
            catch
            {
                // Ignore
            }
        }
    }

    private async Task HandleHttpsConnectTunnelAsync(
        NetworkStream clientStream,
        string clientIp,
        string host,
        int port,
        string rawTarget,
        Stopwatch sw,
        CancellationToken ct)
    {
        using var upstream = new TcpClient { NoDelay = true };
        using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        connectCts.CancelAfter(TimeSpan.FromSeconds(10));

        try
        {
            await upstream.ConnectAsync(host, port, connectCts.Token);
        }
        catch (Exception ex)
        {
            await WritePlainResponseAsync(clientStream, 502, "Bad Gateway", $"Cannot reach {host}:{port} ({ex.Message})", ct);
            RecordRequest(clientIp, "CONNECT", host, port, rawTarget, "ERROR", "TCP_MISS", 502, 0, sw.ElapsedMilliseconds, $"Không kết nối được đích: {ex.Message}");
            return;
        }

        var okBytes = Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\nProxy-Agent: SchoolNetProxy/1.0\r\n\r\n");
        await clientStream.WriteAsync(okBytes, ct);
        await clientStream.FlushAsync(ct);

        await using var upstreamStream = upstream.GetStream();
        using var tunnelCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        tunnelCts.CancelAfter(TimeSpan.FromMinutes(3));

        var upTask = CopyStreamCountingAsync(clientStream, upstreamStream, tunnelCts.Token);
        var downTask = CopyStreamCountingAsync(upstreamStream, clientStream, tunnelCts.Token);

        await Task.WhenAny(upTask, downTask);
        tunnelCts.Cancel();

        long totalBytes = 0;
        try { totalBytes += await upTask; } catch { }
        try { totalBytes += await downTask; } catch { }

        RecordRequest(clientIp, "CONNECT", host, port, rawTarget, "ALLOW", "TCP_TUNNEL", 200, totalBytes, sw.ElapsedMilliseconds, string.Empty);
    }

    private async Task HandlePlainHttpForwardAsync(
        NetworkStream clientStream,
        string clientIp,
        string method,
        string httpVersion,
        string host,
        int port,
        string originPath,
        string fullUrl,
        List<(string Name, string Value)> headers,
        byte[] initialBodyBytes,
        long contentLength,
        ProxyServerSettings cfg,
        Stopwatch sw,
        CancellationToken ct)
    {
        using var upstream = new TcpClient { NoDelay = true };
        using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        connectCts.CancelAfter(TimeSpan.FromSeconds(10));

        try
        {
            await upstream.ConnectAsync(host, port, connectCts.Token);
        }
        catch (Exception ex)
        {
            await WritePlainResponseAsync(clientStream, 502, "Bad Gateway", $"Cannot reach {host}:{port} ({ex.Message})", ct);
            RecordRequest(clientIp, method, host, port, fullUrl, "ERROR", "TCP_MISS", 502, 0, sw.ElapsedMilliseconds, $"Không kết nối được đích: {ex.Message}");
            return;
        }

        await using var upstreamStream = upstream.GetStream();

        var reqBuilder = new StringBuilder();
        var cleanVer = httpVersion.StartsWith("HTTP/1.", StringComparison.OrdinalIgnoreCase) ? httpVersion : "HTTP/1.1";
        reqBuilder.Append(method).Append(' ').Append(originPath).Append(' ').Append(cleanVer).Append("\r\n");

        var hasHost = false;
        string? existingXff = null;
        string? existingVia = null;

        foreach (var (name, value) in headers)
        {
            if (name.Equals("Proxy-Connection", StringComparison.OrdinalIgnoreCase)
                || name.Equals("Proxy-Authorization", StringComparison.OrdinalIgnoreCase)
                || name.Equals("Connection", StringComparison.OrdinalIgnoreCase)
                || name.Equals("Keep-Alive", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (name.Equals("X-Forwarded-For", StringComparison.OrdinalIgnoreCase))
            {
                existingXff = value;
                continue;
            }

            if (name.Equals("Via", StringComparison.OrdinalIgnoreCase))
            {
                existingVia = value;
                continue;
            }

            if (name.Equals("Host", StringComparison.OrdinalIgnoreCase))
            {
                hasHost = true;
            }

            reqBuilder.Append(name).Append(": ").Append(value).Append("\r\n");
        }

        if (!hasHost)
        {
            reqBuilder.Append("Host: ").Append(port == 80 ? host : $"{host}:{port}").Append("\r\n");
        }

        if (cfg.EnableXForwardedFor)
        {
            var xffVal = string.IsNullOrWhiteSpace(existingXff) ? clientIp : $"{existingXff}, {clientIp}";
            reqBuilder.Append("X-Forwarded-For: ").Append(xffVal).Append("\r\n");
        }

        if (cfg.EnableViaHeader)
        {
            var viaVal = string.IsNullOrWhiteSpace(existingVia)
                ? "1.1 SchoolNetProxy"
                : $"{existingVia}, 1.1 SchoolNetProxy";
            reqBuilder.Append("Via: ").Append(viaVal).Append("\r\n");
        }

        reqBuilder.Append("Connection: close\r\n\r\n");

        var forwardHeaderBytes = Encoding.Latin1.GetBytes(reqBuilder.ToString());
        await upstreamStream.WriteAsync(forwardHeaderBytes, ct);

        long relayedBytes = forwardHeaderBytes.Length;
        if (initialBodyBytes.Length > 0)
        {
            await upstreamStream.WriteAsync(initialBodyBytes, ct);
            relayedBytes += initialBodyBytes.Length;
        }

        var remainingBody = contentLength - initialBodyBytes.Length;
        if (remainingBody > 0)
        {
            var bodyBuf = new byte[16 * 1024];
            while (remainingBody > 0)
            {
                var toRead = (int)Math.Min(bodyBuf.Length, remainingBody);
                var read = await clientStream.ReadAsync(bodyBuf.AsMemory(0, toRead), ct);
                if (read <= 0)
                {
                    break;
                }
                await upstreamStream.WriteAsync(bodyBuf.AsMemory(0, read), ct);
                remainingBody -= read;
                relayedBytes += read;
            }
        }

        await upstreamStream.FlushAsync(ct);

        // Stream upstream response back to client while peeking first status line and optionally adding Via response header
        using var respCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        respCts.CancelAfter(TimeSpan.FromSeconds(30));

        var respBuf = new byte[32 * 1024];
        var statusCode = 200;
        var firstChunk = true;

        while (true)
        {
            var read = await upstreamStream.ReadAsync(respBuf, respCts.Token);
            if (read <= 0)
            {
                break;
            }

            if (firstChunk)
            {
                firstChunk = false;
                statusCode = TryExtractHttpStatusCode(respBuf, read);

                if (cfg.EnableViaHeader)
                {
                    var injected = TryInjectResponseViaHeader(respBuf, read);
                    if (injected != null)
                    {
                        await clientStream.WriteAsync(injected, respCts.Token);
                        relayedBytes += injected.Length;
                        continue;
                    }
                }
            }

            await clientStream.WriteAsync(respBuf.AsMemory(0, read), respCts.Token);
            relayedBytes += read;
        }

        await clientStream.FlushAsync(respCts.Token);

        RecordRequest(clientIp, method, host, port, fullUrl, "ALLOW", "TCP_MISS", statusCode, relayedBytes, sw.ElapsedMilliseconds, string.Empty);
    }

    private void RecordRequest(
        string clientIp,
        string method,
        string host,
        int port,
        string targetUrl,
        string action,
        string squidTag,
        int statusCode,
        long bytesTransferred,
        long elapsedMs,
        string ruleReason)
    {
        var nowUtc = DateTime.UtcNow;
        var item = new ProxyRequestLogItem
        {
            Id = Interlocked.Increment(ref _nextLogId),
            TimestampUtc = nowUtc,
            TimestampVn = VietnamTimeHelper.Format(nowUtc),
            ClientIp = clientIp,
            Method = method,
            Host = host,
            Port = port,
            TargetUrl = targetUrl,
            Action = action,
            SquidTag = squidTag,
            StatusCode = statusCode,
            BytesTransferred = bytesTransferred,
            ElapsedMs = elapsedMs,
            RuleReason = ruleReason
        };

        Interlocked.Increment(ref _totalRequests);
        Interlocked.Add(ref _totalBytesTransferred, bytesTransferred);
        if (action == "ALLOW") Interlocked.Increment(ref _allowedRequests);
        else if (action == "BLOCK") Interlocked.Increment(ref _blockedRequests);
        else Interlocked.Increment(ref _errorRequests);

        lock (_statsLock)
        {
            _recentRequests.AddFirst(item);
            while (_recentRequests.Count > MaxRecentLogs)
            {
                _recentRequests.RemoveLast();
            }

            if (!string.IsNullOrWhiteSpace(host))
            {
                _domainStats.TryGetValue(host, out var ds);
                _domainStats[host] = (ds.Total + 1, ds.Blocked + (action == "BLOCK" ? 1 : 0), ds.Bytes + bytesTransferred);
            }

            if (!string.IsNullOrWhiteSpace(clientIp))
            {
                _clientStats.TryGetValue(clientIp, out var cs);
                _clientStats[clientIp] = (cs.Total + 1, cs.Blocked + (action == "BLOCK" ? 1 : 0), cs.Bytes + bytesTransferred);
            }
        }

        AppendSquidAccessLog(item);
    }

    private void AppendSquidAccessLog(ProxyRequestLogItem item)
    {
        try
        {
            var unixSeconds = new DateTimeOffset(item.TimestampUtc).ToUnixTimeMilliseconds() / 1000.0;
            var safeUrl = SanitizeToken(item.TargetUrl, item.Host);
            var safeHost = SanitizeToken(item.Host, "-");
            var safeIp = SanitizeToken(item.ClientIp, "-");
            var mime = item.Method == "CONNECT" ? "-" : "text/html";

            // Standard Squid access.log native format (natively parsed by /LogIds SquidLogRegex + AGG-2003!)
            var line = string.Format(
                CultureInfo.InvariantCulture,
                "{0:F3} {1} {2} {3}/{4} {5} {6} {7} - HIER_DIRECT/{8} {9}",
                unixSeconds,
                item.ElapsedMs,
                safeIp,
                item.SquidTag,
                item.StatusCode,
                item.BytesTransferred,
                item.Method,
                safeUrl,
                safeHost,
                mime);

            lock (_squidLogLock)
            {
                if (File.Exists(_squidLogPath) && new FileInfo(_squidLogPath).Length > MaxSquidLogBytes)
                {
                    var backupPath = Path.Combine(Path.GetDirectoryName(_squidLogPath)!, "schoolnet-proxy.prev.log");
                    File.Copy(_squidLogPath, backupPath, overwrite: true);
                    File.WriteAllText(_squidLogPath, string.Empty, Encoding.UTF8);
                }

                File.AppendAllText(_squidLogPath, line + Environment.NewLine, Encoding.UTF8);
            }
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Không ghi được dòng Squid log.");
        }
    }

    private void MaybeSendBlockTelegramAlert(
        ProxyServerSettings cfg,
        string clientIp,
        string host,
        string method,
        string reason)
    {
        if (!cfg.AlertTelegramOnBlock)
        {
            return;
        }

        var key = $"{clientIp}|{host}";
        var now = DateTime.UtcNow;
        if (_blockAlertCooldown.TryGetValue(key, out var lastSent)
            && (now - lastSent).TotalSeconds < cfg.BlockAlertCooldownSeconds)
        {
            return;
        }

        _blockAlertCooldown[key] = now;
        _ = Task.Run(async () =>
        {
            try
            {
                await _telegramService.NotifySecurityModuleAlertAsync(
                    category: cfg.ExamModeEnabled ? "Proxy Phòng thi" : "Chính sách Proxy",
                    severity: "Warning",
                    targetName: $"{clientIp} → {host}",
                    title: $"Đã chặn truy cập ({method} 403)",
                    details: reason,
                    ct: CancellationToken.None);
            }
            catch
            {
                // Ignore background Telegram failure
            }
        });
    }

    private ProxyRuleItem? MatchBlockRule(string host, ProxyServerSettings cfg)
    {
        var normalized = host.Trim().TrimEnd('.').ToLowerInvariant();
        foreach (var rule in cfg.Rules)
        {
            if (!rule.Enabled)
            {
                continue;
            }

            if (rule.IsExamRule && !cfg.ExamModeEnabled)
            {
                continue;
            }

            var pat = rule.DomainPattern.Trim().TrimStart('.').ToLowerInvariant();
            if (string.IsNullOrEmpty(pat))
            {
                continue;
            }

            if (normalized.Equals(pat, StringComparison.OrdinalIgnoreCase)
                || normalized.EndsWith("." + pat, StringComparison.OrdinalIgnoreCase))
            {
                return rule;
            }
        }

        return null;
    }

    private bool IsSelfLoopTarget(string host, int port, int listenPort)
    {
        if (port != listenPort)
        {
            return false;
        }

        if (host.Equals("localhost", StringComparison.OrdinalIgnoreCase)
            || host == "127.0.0.1"
            || host == "::1")
        {
            return true;
        }

        var profile = _inspector.GetActiveNetworkProfile();
        return !string.IsNullOrWhiteSpace(profile.LocalIpAddress)
               && host.Equals(profile.LocalIpAddress, StringComparison.OrdinalIgnoreCase);
    }

    private static async Task<(byte[]? HeaderBytes, byte[] InitialBodyBytes)> ReadHttpHeaderBlockAsync(
        NetworkStream stream,
        CancellationToken ct)
    {
        using var ms = new MemoryStream();
        var buf = new byte[4096];
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(10));

        while (ms.Length < MaxHeaderBytes)
        {
            var read = await stream.ReadAsync(buf, timeoutCts.Token);
            if (read <= 0)
            {
                break;
            }

            ms.Write(buf, 0, read);
            var data = ms.GetBuffer();
            var total = (int)ms.Length;
            var markerIdx = FindHeaderTerminator(data, total);
            if (markerIdx >= 0)
            {
                var headerLen = markerIdx + 4;
                var header = new byte[headerLen];
                Buffer.BlockCopy(data, 0, header, 0, headerLen);

                var bodyLen = total - headerLen;
                var body = bodyLen > 0 ? new byte[bodyLen] : Array.Empty<byte>();
                if (bodyLen > 0)
                {
                    Buffer.BlockCopy(data, headerLen, body, 0, bodyLen);
                }

                return (header, body);
            }
        }

        return (null, Array.Empty<byte>());
    }

    private static int FindHeaderTerminator(byte[] buffer, int length)
    {
        for (var i = 0; i <= length - 4; i++)
        {
            if (buffer[i] == '\r' && buffer[i + 1] == '\n' && buffer[i + 2] == '\r' && buffer[i + 3] == '\n')
            {
                return i;
            }
        }
        return -1;
    }

    private static async Task<long> CopyStreamCountingAsync(Stream src, Stream dst, CancellationToken ct)
    {
        var buf = new byte[32 * 1024];
        long total = 0;
        while (!ct.IsCancellationRequested)
        {
            var read = await src.ReadAsync(buf, ct);
            if (read <= 0)
            {
                break;
            }
            await dst.WriteAsync(buf.AsMemory(0, read), ct);
            total += read;
        }
        return total;
    }

    private static async Task WritePlainResponseAsync(
        NetworkStream stream,
        int code,
        string reasonPhrase,
        string body,
        CancellationToken ct)
    {
        var bodyBytes = Encoding.UTF8.GetBytes(body);
        var hdr = $"HTTP/1.1 {code} {reasonPhrase}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {bodyBytes.Length}\r\nConnection: close\r\n\r\n";
        await stream.WriteAsync(Encoding.ASCII.GetBytes(hdr), ct);
        await stream.WriteAsync(bodyBytes, ct);
        await stream.FlushAsync(ct);
    }

    private static async Task WriteBlockedConnectResponseAsync(
        NetworkStream stream,
        string host,
        string reason,
        CancellationToken ct)
    {
        var body = $"SchoolNet Forward Proxy da chan ket noi toi {host}. Ly do: {reason}";
        await WritePlainResponseAsync(stream, 403, "Forbidden", body, ct);
    }

    private static async Task<int> WriteBlockedHtmlPageAsync(
        NetworkStream stream,
        string host,
        string reason,
        bool examMode,
        CancellationToken ct)
    {
        var modeBadge = examMode ? "CHẾ ĐỘ PHÒNG THI ĐANG BẬT" : "CHÍNH SÁCH MẠNG NHÀ TRƯỜNG";
        var html = $$"""
            <!DOCTYPE html>
            <html lang="vi">
            <head><meta charset="utf-8"><title>Truy cập bị chặn - SchoolNet Proxy</title>
            <style>body{background:#0b1120;color:#e2e8f0;font-family:Segoe UI,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;}
            .card{background:#111c33;border:1px solid #ef4444;border-radius:14px;padding:28px 34px;max-width:560px;box-shadow:0 20px 50px rgba(0,0,0,.45);}
            .badge{display:inline-block;background:rgba(239,68,68,.18);color:#fca5a5;border:1px solid rgba(239,68,68,.4);padding:4px 10px;border-radius:999px;font-size:12px;font-weight:700;}
            h1{margin:14px 0 8px;font-size:22px;color:#f8fafc;} code{background:#0f172a;padding:2px 6px;border-radius:6px;color:#38bdf8;}</style></head>
            <body><div class="card">
            <span class="badge">{{WebUtility.HtmlEncode(modeBadge)}}</span>
            <h1>Truy cập bị chặn bởi SchoolNet Proxy</h1>
            <p>Tên miền đích: <code>{{WebUtility.HtmlEncode(host)}}</code></p>
            <p>Lý do: <strong>{{WebUtility.HtmlEncode(reason)}}</strong></p>
            <p style="font-size:12px;color:#94a3b8;margin-top:18px;">Hệ thống Giám sát Mạng Nhà trường (SchoolNetMonitor) đã ghi nhận sự kiện này vào Squid Access Log.</p>
            </div></body></html>
            """;
        var bodyBytes = Encoding.UTF8.GetBytes(html);
        var header = $"HTTP/1.1 403 Forbidden\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {bodyBytes.Length}\r\nVia: 1.1 SchoolNetProxy\r\nConnection: close\r\n\r\n";
        var headerBytes = Encoding.ASCII.GetBytes(header);
        await stream.WriteAsync(headerBytes, ct);
        await stream.WriteAsync(bodyBytes, ct);
        await stream.FlushAsync(ct);
        return headerBytes.Length + bodyBytes.Length;
    }

    private static (string Host, int Port) ParseHostPort(string target, int defaultPort)
    {
        var t = target.Trim();
        if (t.StartsWith('['))
        {
            var endBracket = t.IndexOf(']');
            if (endBracket > 0)
            {
                var h = t[1..endBracket];
                if (endBracket + 2 < t.Length && t[endBracket + 1] == ':' && int.TryParse(t[(endBracket + 2)..], out var p))
                {
                    return (h, p);
                }
                return (h, defaultPort);
            }
        }

        var colon = t.LastIndexOf(':');
        if (colon > 0 && int.TryParse(t[(colon + 1)..], out var port))
        {
            return (t[..colon], Math.Clamp(port, 1, 65535));
        }

        return (t, defaultPort);
    }

    private static (string Host, int Port, string OriginPath, string FullUrl) ParseHttpForwardTarget(
        string rawTarget,
        string? hostHeader)
    {
        if (Uri.TryCreate(rawTarget, UriKind.Absolute, out var absUri)
            && (absUri.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase)
                || absUri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase)))
        {
            var path = string.IsNullOrEmpty(absUri.PathAndQuery) ? "/" : absUri.PathAndQuery;
            return (absUri.Host, absUri.Port, path, absUri.AbsoluteUri);
        }

        if (!string.IsNullOrWhiteSpace(hostHeader))
        {
            var (host, port) = ParseHostPort(hostHeader, 80);
            var path = rawTarget.StartsWith('/') ? rawTarget : "/" + rawTarget;
            var full = port == 80 ? $"http://{host}{path}" : $"http://{host}:{port}{path}";
            return (host, port, path, full);
        }

        return (string.Empty, 80, "/", rawTarget);
    }

    private static int TryExtractHttpStatusCode(byte[] buf, int length)
    {
        var max = Math.Min(length, 64);
        var line = Encoding.ASCII.GetString(buf, 0, max);
        var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length >= 2 && int.TryParse(parts[1], out var code) && code is >= 100 and <= 599)
        {
            return code;
        }
        return 200;
    }

    private static byte[]? TryInjectResponseViaHeader(byte[] buf, int length)
    {
        var idx = FindHeaderTerminator(buf, length);
        if (idx < 0)
        {
            return null;
        }

        var headerText = Encoding.Latin1.GetString(buf, 0, idx);
        if (headerText.Contains("\r\nVia:", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var viaBytes = Encoding.ASCII.GetBytes("\r\nVia: 1.1 SchoolNetProxy");
        var result = new byte[length + viaBytes.Length];
        Buffer.BlockCopy(buf, 0, result, 0, idx);
        Buffer.BlockCopy(viaBytes, 0, result, idx, viaBytes.Length);
        Buffer.BlockCopy(buf, idx, result, idx + viaBytes.Length, length - idx);
        return result;
    }

    private static string NormalizeDomainPattern(string raw)
    {
        var s = (raw ?? string.Empty).Trim().ToLowerInvariant();
        if (s.StartsWith("http://", StringComparison.OrdinalIgnoreCase)) s = s[7..];
        if (s.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) s = s[8..];
        var slash = s.IndexOf('/');
        if (slash >= 0) s = s[..slash];
        var colon = s.IndexOf(':');
        if (colon >= 0) s = s[..colon];
        return s.TrimStart('*', '.').TrimEnd('.');
    }

    private static string SanitizeToken(string? raw, string fallback)
    {
        if (string.IsNullOrWhiteSpace(raw)) return fallback;
        return raw.Replace('\r', '_').Replace('\n', '_').Replace(' ', '_');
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

    private ProxyServerSettings LoadSettings()
    {
        try
        {
            if (File.Exists(_settingsPath))
            {
                var json = File.ReadAllText(_settingsPath, Encoding.UTF8);
                var parsed = JsonSerializer.Deserialize<ProxyServerSettings>(json);
                if (parsed != null)
                {
                    parsed.Rules ??= new List<ProxyRuleItem>();
                    return parsed;
                }
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Không đọc được cấu hình Proxy, dùng cấu hình mặc định.");
        }

        var defaults = CreateDefaultSettings();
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
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Không lưu được proxy-server-settings.json.");
        }
    }

    private static ProxyServerSettings CreateDefaultSettings()
    {
        var nowVn = VietnamTimeHelper.Format(DateTime.UtcNow);
        return new ProxyServerSettings
        {
            AutoStart = false,
            ListenPort = 8888,
            BindAllInterfaces = true,
            ExamModeEnabled = false,
            EnableViaHeader = true,
            EnableXForwardedFor = true,
            AlertTelegramOnBlock = true,
            BlockAlertCooldownSeconds = 30,
            Rules = new List<ProxyRuleItem>
            {
                new() { Id = "exam-ai1", DomainPattern = "chatgpt.com", Category = "AI / Phòng thi", Reason = "Chặn công cụ AI trong giờ kiểm tra/thi", IsExamRule = true, Enabled = true, CreatedAtVn = nowVn },
                new() { Id = "exam-ai2", DomainPattern = "openai.com", Category = "AI / Phòng thi", Reason = "Chặn công cụ AI trong giờ kiểm tra/thi", IsExamRule = true, Enabled = true, CreatedAtVn = nowVn },
                new() { Id = "exam-ai3", DomainPattern = "claude.ai", Category = "AI / Phòng thi", Reason = "Chặn công cụ AI trong giờ kiểm tra/thi", IsExamRule = true, Enabled = true, CreatedAtVn = nowVn },
                new() { Id = "exam-sn1", DomainPattern = "facebook.com", Category = "Mạng xã hội", Reason = "Chặn mạng xã hội trong giờ thi thực hành", IsExamRule = true, Enabled = true, CreatedAtVn = nowVn },
                new() { Id = "exam-sn2", DomainPattern = "tiktok.com", Category = "Mạng xã hội", Reason = "Chặn mạng xã hội / video ngắn trong phòng thi", IsExamRule = true, Enabled = true, CreatedAtVn = nowVn },
                new() { Id = "exam-sn3", DomainPattern = "youtube.com", Category = "Giải trí", Reason = "Hạn chế video giải trí trong phòng thi", IsExamRule = true, Enabled = true, CreatedAtVn = nowVn },
                new() { Id = "pol-test", DomainPattern = "example.org", Category = "Kiểm thử Chính sách", Reason = "Tên miền mẫu để kiểm thử chặn 403 bất kỳ lúc nào", IsExamRule = false, Enabled = true, CreatedAtVn = nowVn }
            }
        };
    }

    private static ProxyServerSettings CloneSettings(ProxyServerSettings src) => new()
    {
        AutoStart = src.AutoStart,
        ListenPort = src.ListenPort,
        BindAllInterfaces = src.BindAllInterfaces,
        ExamModeEnabled = src.ExamModeEnabled,
        EnableViaHeader = src.EnableViaHeader,
        EnableXForwardedFor = src.EnableXForwardedFor,
        AlertTelegramOnBlock = src.AlertTelegramOnBlock,
        BlockAlertCooldownSeconds = src.BlockAlertCooldownSeconds,
        Rules = src.Rules.Select(r => new ProxyRuleItem
        {
            Id = r.Id,
            DomainPattern = r.DomainPattern,
            Category = r.Category,
            Reason = r.Reason,
            IsExamRule = r.IsExamRule,
            Enabled = r.Enabled,
            CreatedAtVn = r.CreatedAtVn
        }).ToList()
    };

    public void Dispose()
    {
        Stop();
        _connSemaphore.Dispose();
    }
}
