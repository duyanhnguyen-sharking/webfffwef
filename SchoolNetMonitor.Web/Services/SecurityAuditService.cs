using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using SchoolNetMonitor.Web.Models;

namespace SchoolNetMonitor.Web.Services;

public class SecurityAuditService
{
    private sealed record PortSpec(int Port, string Service, string RiskWhenOpen, string Note, bool SendHttpHead = false);

    private static readonly PortSpec[] CommonPorts =
    {
        new(21, "FTP", "Cao", "Truyền tệp không mã hóa, dễ bị nghe lén mật khẩu."),
        new(22, "SSH", "Trung bình", "Quản trị từ xa — nên giới hạn IP nội bộ và tắt đăng nhập mật khẩu yếu."),
        new(23, "Telnet", "Cao", "Giao thức quản trị lỗi thời không mã hóa — cần tắt ngay và thay bằng SSH."),
        new(25, "SMTP", "Trung bình", "Cổng gửi thư — cần kiểm tra tránh bị lợi dụng gửi thư rác (Open Relay)."),
        new(53, "DNS", "An toàn", "Dịch vụ phân giải tên miền — kiểm tra chống DNS Amplification."),
        new(80, "HTTP", "Trung bình", "Web không mã hóa — nên chuyển hướng sang HTTPS (443).", true),
        new(135, "MS-RPC", "Cao", "Cổng RPC của Windows — không nên để mở ra ngoài mạng nội bộ."),
        new(139, "NetBIOS", "Cao", "Chia sẻ mạng Windows cũ — rủi ro tấn công LAN cao."),
        new(443, "HTTPS", "An toàn", "Web có mã hóa TLS/SSL."),
        new(445, "SMB", "Cao", "Chia sẻ file Windows — mục tiêu phổ biến của mã độc tống tiền (WannaCry/Ransomware)."),
        new(1433, "SQL Server", "Cao", "Cổng cơ sở dữ liệu — tuyệt đối chỉ nên mở nội bộ giữa Server Web và DB."),
        new(3306, "MySQL", "Cao", "Cổng cơ sở dữ liệu — cần chặn truy cập từ mạng sinh viên/Wi-Fi."),
        new(3389, "RDP", "Cao", "Remote Desktop Windows — hay bị tấn công dò mật khẩu Brute-Force."),
        new(5432, "PostgreSQL", "Cao", "Cổng cơ sở dữ liệu — cần giới hạn truy cập theo IP tin cậy."),
        new(8080, "HTTP / Proxy", "Trung bình", "Thường là Squid/Nginx Proxy hoặc Web quản trị — kiểm tra xác thực truy cập.", true),
        new(8443, "HTTPS Alt", "An toàn", "Cổng HTTPS thay thế / Web quản trị.")
    };

    private static readonly (string Name, string Category, string Note)[] LeakHeadersToWatch =
    {
        ("Server", "Lộ phiên bản máy chủ", "Tiết lộ phần mềm web server (Apache/Nginx/IIS/Kestrel) giúp kẻ tấn công dò lỗ hổng."),
        ("X-Powered-By", "Lộ công nghệ lập trình", "Tiết lộ framework/ngôn ngữ (PHP/ASP.NET/Express) — nên ẩn đi."),
        ("X-AspNet-Version", "Lộ phiên bản .NET", "Tiết lộ phiên bản ASP.NET đang chạy."),
        ("Via", "Rò rỉ Proxy trung gian", "Cho thấy lưu lượng đang đi qua Proxy (Squid/CDN) và lộ tên/phiên bản Proxy."),
        ("X-Forwarded-For", "Rò rỉ IP chuyển tiếp Proxy", "Chứa chuỗi IP Client phía sau Proxy — dễ làm lộ IP thật nếu cấu hình sai."),
        ("X-Forwarded-Host", "Header chuyển tiếp Proxy", "Cho thấy có Reverse Proxy chuyển tiếp tên miền."),
        ("X-Real-IP", "Header IP thật từ Proxy", "Reverse Proxy đang gắn IP gốc của client."),
        ("X-Cache", "Thông tin Proxy Cache", "Cho thấy trạng thái bộ nhớ đệm của Proxy/CDN.")
    };

    private static readonly string[] ExpectedSecurityHeaders =
    {
        "Strict-Transport-Security",
        "Content-Security-Policy",
        "X-Frame-Options",
        "X-Content-Type-Options",
        "Referrer-Policy"
    };

    public async Task<PortAuditReport> RunPortAuditAsync(string rawHost, CancellationToken ct = default)
    {
        var host = NormalizeHost(rawHost);
        var report = new PortAuditReport
        {
            TargetHost = host,
            ScannedAtVn = VietnamTimeHelper.Format(DateTime.UtcNow)
        };

        if (string.IsNullOrWhiteSpace(host))
        {
            report.ErrorMessage = "Vui lòng nhập địa chỉ IP hoặc tên miền hợp lệ để kiểm tra.";
            return report;
        }

        using var semaphore = new SemaphoreSlim(16);
        var tasks = CommonPorts.Select(async spec =>
        {
            await semaphore.WaitAsync(ct);
            try
            {
                return await ProbeAndGrabBannerAsync(host, spec, ct);
            }
            finally
            {
                semaphore.Release();
            }
        });

        var items = (await Task.WhenAll(tasks))
            .OrderByDescending(i => i.IsOpen)
            .ThenBy(i => i.Port)
            .ToList();

        report.Items = items;
        report.OpenPortsCount = items.Count(i => i.IsOpen);
        report.HighRiskCount = items.Count(i => i.IsOpen && i.RiskLevel == "Cao");
        return report;
    }

    public async Task<ProxyHttpAuditReport> RunProxyHttpSslAuditAsync(
        string rawUrl,
        string? explicitProxyRaw = null,
        CancellationToken ct = default)
    {
        var trimmed = rawUrl.Trim();
        if (!trimmed.StartsWith("http://", StringComparison.OrdinalIgnoreCase)
            && !trimmed.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            trimmed = "https://" + trimmed;
        }

        var report = new ProxyHttpAuditReport { TargetUrl = trimmed };
        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out var uri))
        {
            report.ErrorMessage = "URL không hợp lệ (ví dụ hợp lệ: https://google.com hoặc http://192.168.1.1).";
            return report;
        }

        Uri? explicitProxyUri = null;
        if (!string.IsNullOrWhiteSpace(explicitProxyRaw))
        {
            var proxyStr = explicitProxyRaw.Trim();
            if (!proxyStr.StartsWith("http://", StringComparison.OrdinalIgnoreCase)
                && !proxyStr.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            {
                proxyStr = "http://" + proxyStr;
            }

            if (!Uri.TryCreate(proxyStr, UriKind.Absolute, out explicitProxyUri) || explicitProxyUri.Port <= 0)
            {
                report.ErrorMessage = "Địa chỉ Forward Proxy không hợp lệ (ví dụ hợp lệ: 192.168.1.10:3128 hoặc http://127.0.0.1:8080).";
                return report;
            }

            report.ExplicitProxyRequested = true;
            report.ExplicitProxyUri = explicitProxyUri.ToString();

            var proxySw = Stopwatch.StartNew();
            try
            {
                using var tcp = new TcpClient();
                using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                timeoutCts.CancelAfter(TimeSpan.FromMilliseconds(2000));
                await tcp.ConnectAsync(explicitProxyUri.Host, explicitProxyUri.Port, timeoutCts.Token);
                proxySw.Stop();
                report.ExplicitProxyTcpReachable = true;
                report.ExplicitProxyConnectMs = Math.Round(proxySw.Elapsed.TotalMilliseconds, 1);
            }
            catch (Exception ex)
            {
                proxySw.Stop();
                report.ExplicitProxyConnectMs = Math.Round(proxySw.Elapsed.TotalMilliseconds, 1);
                report.ErrorMessage = $"Không kết nối được TCP tới Forward Proxy {explicitProxyUri.Host}:{explicitProxyUri.Port} ({ex.Message}).";
                return report;
            }
        }
        else
        {
            try
            {
                var proxyUri = HttpClient.DefaultProxy.GetProxy(uri);
                if (proxyUri != null && !string.Equals(proxyUri.Host, uri.Host, StringComparison.OrdinalIgnoreCase))
                {
                    report.SystemProxyDetected = true;
                    report.SystemProxyUri = proxyUri.ToString();
                }
            }
            catch
            {
                // Bỏ qua nếu hệ thống không cấu hình proxy.
            }
        }

        try
        {
            var ips = await Dns.GetHostAddressesAsync(uri.Host, ct);
            report.ResolvedIps = ips.Select(i => i.ToString()).Distinct().ToList();
        }
        catch
        {
            report.ResolvedIps = new List<string>();
        }

        string? sslSubject = null;
        string? sslIssuer = null;
        DateTime? sslFrom = null;
        DateTime? sslTo = null;
        SslPolicyErrors? sslErrors = null;

        var handler = new SocketsHttpHandler
        {
            ConnectTimeout = TimeSpan.FromSeconds(4),
            AllowAutoRedirect = true,
            UseProxy = explicitProxyUri != null || HttpClient.DefaultProxy != null,
            Proxy = explicitProxyUri != null ? new WebProxy(explicitProxyUri) : HttpClient.DefaultProxy,
            SslOptions = new SslClientAuthenticationOptions
            {
                RemoteCertificateValidationCallback = (_, cert, _, errors) =>
                {
                    sslErrors = errors;
                    if (cert != null)
                    {
                        using var x509 = new X509Certificate2(cert);
                        sslSubject = x509.Subject;
                        sslIssuer = x509.Issuer;
                        sslFrom = x509.NotBefore.ToUniversalTime();
                        sslTo = x509.NotAfter.ToUniversalTime();
                    }
                    return true;
                }
            }
        };

        var sw = Stopwatch.StartNew();
        try
        {
            using var client = new HttpClient(handler, disposeHandler: true);
            client.Timeout = TimeSpan.FromSeconds(6);
            client.DefaultRequestHeaders.UserAgent.ParseAdd("SchoolNetMonitor-Audit/1.0");

            using var response = await client.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, ct);
            sw.Stop();

            report.StatusCode = (int)response.StatusCode;
            report.ResponseTimeMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1);

            var allHeaders = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var h in response.Headers)
            {
                allHeaders[h.Key] = string.Join(", ", h.Value);
            }
            foreach (var h in response.Content.Headers)
            {
                allHeaders[h.Key] = string.Join(", ", h.Value);
            }

            report.AllResponseHeaders = allHeaders;

            foreach (var (name, category, note) in LeakHeadersToWatch)
            {
                if (allHeaders.TryGetValue(name, out var val))
                {
                    report.LeakHeaders.Add(new HeaderLeakFinding
                    {
                        HeaderName = name,
                        Value = val,
                        Category = category,
                        RiskNote = note
                    });
                }
            }

            foreach (var secHeader in ExpectedSecurityHeaders)
            {
                if (!allHeaders.ContainsKey(secHeader))
                {
                    report.MissingSecurityHeaders.Add(secHeader);
                }
            }

            if (report.ExplicitProxyRequested)
            {
                var proxyHeaderNames = report.LeakHeaders
                    .Where(h => h.HeaderName.Contains("Via", StringComparison.OrdinalIgnoreCase)
                                || h.HeaderName.Contains("Forward", StringComparison.OrdinalIgnoreCase)
                                || h.HeaderName.Contains("Cache", StringComparison.OrdinalIgnoreCase))
                    .Select(h => h.HeaderName)
                    .ToList();

                report.ProxyPolicyAssessment = report.StatusCode switch
                {
                    407 => "Proxy yêu cầu xác thực (HTTP 407 Proxy Authentication Required) — Đã bảo vệ khỏi dùng chùa (Open Proxy).",
                    403 => "Proxy đã CHẶN truy cập tới URL mục tiêu (HTTP 403 Forbidden / Policy Denied).",
                    >= 200 and < 400 when proxyHeaderNames.Count > 0 =>
                        $"Proxy cho phép đi qua không cần mật khẩu (HTTP {report.StatusCode}) và có lộ header chuyển tiếp ({string.Join(", ", proxyHeaderNames)}) — Cần kiểm tra ACL.",
                    >= 200 and < 400 =>
                        $"Proxy cho phép đi qua không cần mật khẩu (HTTP {report.StatusCode}, không thấy header Via/X-Forwarded-For trong phản hồi).",
                    _ => $"Proxy phản hồi mã HTTP {report.StatusCode}."
                };
            }

            if (sslTo.HasValue && sslFrom.HasValue)
            {
                report.HasSsl = true;
                report.SslSubject = sslSubject ?? "-";
                report.SslIssuer = sslIssuer ?? "-";
                report.SslValidFromVn = VietnamTimeHelper.Format(sslFrom.Value, "dd/MM/yyyy");
                report.SslValidToVn = VietnamTimeHelper.Format(sslTo.Value, "dd/MM/yyyy");
                report.SslDaysRemaining = (int)Math.Floor((sslTo.Value - DateTime.UtcNow).TotalDays);
                report.HasSslPolicyError = sslErrors.HasValue && sslErrors.Value != SslPolicyErrors.None;

                if (report.HasSslPolicyError)
                {
                    report.SslStatusText = $"Cảnh báo SSL ({sslErrors.GetValueOrDefault()})";
                }
                else if (report.SslDaysRemaining < 0)
                {
                    report.SslStatusText = "Đã hết hạn SSL!";
                }
                else if (report.SslDaysRemaining <= 14)
                {
                    report.SslStatusText = $"Sắp hết hạn ({report.SslDaysRemaining} ngày)";
                }
                else
                {
                    report.SslStatusText = $"Hợp lệ (còn {report.SslDaysRemaining} ngày)";
                }
            }
        }
        catch (Exception ex)
        {
            sw.Stop();
            report.ResponseTimeMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1);

            var statusFromEx = (ex as HttpRequestException)?.StatusCode;
            if (report.ExplicitProxyRequested &&
                (statusFromEx is HttpStatusCode.ProxyAuthenticationRequired or HttpStatusCode.Forbidden
                 || ex.Message.Contains("407", StringComparison.Ordinal)
                 || ex.Message.Contains("403", StringComparison.Ordinal)))
            {
                var is407 = statusFromEx == HttpStatusCode.ProxyAuthenticationRequired
                            || ex.Message.Contains("407", StringComparison.Ordinal);
                report.StatusCode = is407 ? 407 : 403;
                report.ProxyPolicyAssessment = is407
                    ? "Proxy yêu cầu xác thực (HTTP 407 Proxy Authentication Required) cho kết nối HTTPS Tunnel — An toàn khỏi dùng chùa (Open Proxy)."
                    : "Proxy đã CHẶN kết nối HTTPS Tunnel tới tên miền mục tiêu (HTTP 403 Forbidden / Policy Denied).";
            }
            else
            {
                report.ErrorMessage = $"Không thể kết nối HTTP/SSL tới {uri}: {ex.Message}";
            }
        }

        return report;
    }

    public async Task<TracerouteReport> RunTracerouteAsync(string rawHost, CancellationToken ct = default)
    {
        var host = NormalizeHost(rawHost);
        var report = new TracerouteReport { TargetHost = host };

        if (string.IsNullOrWhiteSpace(host))
        {
            report.ErrorMessage = "Vui lòng nhập IP hoặc tên miền cần dò đường đi.";
            return report;
        }

        IPAddress targetIp;
        try
        {
            var addresses = await Dns.GetHostAddressesAsync(host, ct);
            targetIp = addresses.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork)
                ?? addresses.First();
            report.ResolvedIp = targetIp.ToString();
        }
        catch (Exception ex)
        {
            report.ErrorMessage = $"Không phân giải được '{host}': {ex.Message}";
            return report;
        }

        using var ping = new Ping();
        var buffer = Encoding.ASCII.GetBytes("SchoolNetTrace01");
        var consecutiveTimeouts = 0;

        for (var ttl = 1; ttl <= 20; ttl++)
        {
            if (ct.IsCancellationRequested) break;

            var options = new PingOptions(ttl, dontFragment: true);
            try
            {
                var sw = Stopwatch.StartNew();
                var reply = await ping.SendPingAsync(targetIp, 1200, buffer, options);
                sw.Stop();

                if (reply.Status == IPStatus.Success || reply.Status == IPStatus.TtlExpired)
                {
                    consecutiveTimeouts = 0;
                    var hopIp = reply.Address?.ToString() ?? "*";
                    var hopHost = hopIp != "*" ? await ResolveHostFastAsync(hopIp) : string.Empty;

                    report.Hops.Add(new TracerouteHopItem
                    {
                        HopNumber = ttl,
                        Address = hopIp,
                        Hostname = hopHost,
                        RoundtripMs = reply.Status == IPStatus.Success ? reply.RoundtripTime : sw.ElapsedMilliseconds,
                        Status = reply.Status == IPStatus.Success ? "Đích cuối" : "Chặng trung gian"
                    });

                    if (reply.Status == IPStatus.Success)
                    {
                        break;
                    }
                }
                else
                {
                    consecutiveTimeouts++;
                    report.Hops.Add(new TracerouteHopItem
                    {
                        HopNumber = ttl,
                        Address = "*",
                        Status = $"Timeout ({reply.Status})"
                    });

                    if (consecutiveTimeouts >= 5)
                    {
                        break;
                    }
                }
            }
            catch (Exception ex)
            {
                report.ErrorMessage = $"Lỗi khi gửi gói tin Traceroute: {ex.Message}";
                break;
            }
        }

        return report;
    }

    public async Task<DnsLookupReport> RunDnsLookupAsync(string rawDomain, CancellationToken ct = default)
    {
        var domain = NormalizeHost(rawDomain);
        var report = new DnsLookupReport { Domain = domain };

        if (string.IsNullOrWhiteSpace(domain))
        {
            report.ErrorMessage = "Vui lòng nhập tên miền cần tra cứu.";
            return report;
        }

        var sw = Stopwatch.StartNew();
        try
        {
            var entry = await Dns.GetHostEntryAsync(domain, ct);
            sw.Stop();

            report.CanonicalName = entry.HostName;
            report.Addresses = entry.AddressList.Select(a => a.ToString()).Distinct().ToList();
            report.LookupMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1);
        }
        catch (Exception ex)
        {
            sw.Stop();
            report.LookupMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1);
            report.ErrorMessage = $"Không tra cứu được DNS '{domain}': {ex.Message}";
        }

        return report;
    }

    private static async Task<PortAuditItem> ProbeAndGrabBannerAsync(string host, PortSpec spec, CancellationToken ct)
    {
        var sw = Stopwatch.StartNew();
        try
        {
            using var client = new TcpClient();
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(750);

            await client.ConnectAsync(host, spec.Port, timeoutCts.Token);
            sw.Stop();

            var banner = await TryGrabBannerAsync(client, host, spec.SendHttpHead, ct);
            return new PortAuditItem
            {
                Port = spec.Port,
                ServiceName = spec.Service,
                IsOpen = true,
                LatencyMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1),
                Banner = banner,
                RiskLevel = spec.RiskWhenOpen,
                RiskNote = spec.Note
            };
        }
        catch
        {
            sw.Stop();
            return new PortAuditItem
            {
                Port = spec.Port,
                ServiceName = spec.Service,
                IsOpen = false,
                LatencyMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1),
                RiskLevel = "An toàn",
                RiskNote = "Cổng đang đóng / được tường lửa bảo vệ."
            };
        }
    }

    private static async Task<string> TryGrabBannerAsync(
        TcpClient client,
        string host,
        bool sendHttpHead,
        CancellationToken ct)
    {
        try
        {
            var stream = client.GetStream();
            using var readCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            readCts.CancelAfter(450);

            if (sendHttpHead)
            {
                var req = Encoding.ASCII.GetBytes($"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n");
                await stream.WriteAsync(req, readCts.Token);
            }

            var buf = new byte[180];
            var n = await stream.ReadAsync(buf, readCts.Token);
            if (n <= 0)
            {
                return string.Empty;
            }

            var raw = Encoding.ASCII.GetString(buf, 0, n);
            var firstLine = raw.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? raw;
            return new string(firstLine.Where(ch => !char.IsControl(ch)).Take(90).ToArray()).Trim();
        }
        catch
        {
            return string.Empty;
        }
    }

    private static async Task<string> ResolveHostFastAsync(string ip)
    {
        try
        {
            var task = Dns.GetHostEntryAsync(ip);
            var done = await Task.WhenAny(task, Task.Delay(200));
            return done == task ? (await task).HostName : string.Empty;
        }
        catch
        {
            return string.Empty;
        }
    }

    private static string NormalizeHost(string input)
    {
        var text = (input ?? string.Empty).Trim();
        if (text.StartsWith("http://", StringComparison.OrdinalIgnoreCase)
            || text.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            if (Uri.TryCreate(text, UriKind.Absolute, out var uri))
            {
                return uri.Host;
            }
        }

        return text.Split('/')[0].Split(':')[0].Trim();
    }
}
