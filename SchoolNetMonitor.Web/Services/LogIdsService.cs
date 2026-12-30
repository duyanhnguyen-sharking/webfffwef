using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using SchoolNetMonitor.Web.Models;

namespace SchoolNetMonitor.Web.Services;

public class LogIdsService
{
    private const int MaxLinesPerAnalysis = 50_000;
    private const int MaxFindingsStored = 1_000;
    private const long MaxSelfAccessLogBytes = 5 * 1024 * 1024;
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(120);

    private readonly string _selfAccessLogDirectory;
    private readonly string _selfAccessLogPath;
    private readonly object _writeLock = new();
    private readonly ConcurrentDictionary<string, LogIdsAnalysisReport> _reportCache = new();
    private readonly ConcurrentQueue<string> _reportCacheOrder = new();

    private sealed record RegexRuleSpec(
        IdsRuleDefinition Definition,
        Regex Pattern,
        Func<ParsedLogEntry, string> TargetSelector);

    // Regex patterns compiled once with match timeout to guard against ReDoS on untrusted log text.
    private static readonly Regex CombinedLogRegex = new(
        @"^(?<ip>\S+)\s+\S+\s+\S+\s+\[(?<ts>[^\]]+)\]\s+""(?<method>[A-Z]+)\s+(?<target>\S+?)(?:\s+HTTP/[\d.]+)?""\s+(?<status>\d{3}|-)\s+\S+(?:\s+""(?<ref>[^""]*)""\s+""(?<ua>[^""]*)"")?(?<tail>.*)$",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex SquidLogRegex = new(
        @"^(?<ts>\d+\.\d+)\s+(?<elapsed>\d+)\s+(?<ip>\S+)\s+(?<tag>[A-Z_]+)/(?<status>\d{3})\s+\d+\s+(?<method>[A-Z]+)\s+(?<url>\S+)\s+",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex FallbackHttpRegex = new(
        @"(?<ip>\b(?:\d{1,3}\.){3}\d{1,3}\b).*?\b(?<method>GET|POST|PUT|DELETE|HEAD|OPTIONS|CONNECT|PATCH)\s+(?<url>\S+)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex ProxyTailXffRegex = new(
        @"(?:xff|X-Forwarded-For)=""(?<xff>[^""]*)""",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex ProxyTailViaRegex = new(
        @"(?:via|Via)=""(?<via>[^""]*)""",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex NonStandardConnectPortRegex = new(
        @":(?<port>\d{1,5})$",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly RegexRuleSpec[] SignatureSpecs =
    {
        new(
            new IdsRuleDefinition
            {
                RuleId = "SID-1001",
                Name = "SQL Injection (SQLi)",
                Category = "Tấn công Ứng dụng Web",
                Severity = "Critical",
                PatternDescription = "UNION SELECT, OR 1=1, SLEEP(), WAITFOR DELAY, INFORMATION_SCHEMA, xp_cmdshell",
                Recommendation = "Kiểm tra tham số truy vấn tại Web/Database, bật Prepared Statements và chặn IP nguồn trên Firewall/WAF."
            },
            new Regex(
                @"(?:\bunion\s+(?:all\s+)?select\b|(?:'|%27)\s*(?:or|and)\s+[\w'""]+\s*=\s*[\w'""]+|\bor\s+1\s*=\s*1\b|\b(?:sleep|benchmark)\s*\(\s*\d+|\bwaitfor\s+delay\b|\binformation_schema\b|\bxp_cmdshell\b|(?:'|%27)\s*(?:--|#|/\*))",
                RegexOptions.Compiled | RegexOptions.IgnoreCase,
                RegexTimeout),
            e => $"{e.TargetUrl} {e.ProxyHeaderInfo}"
        ),
        new(
            new IdsRuleDefinition
            {
                RuleId = "SID-1002",
                Name = "Cross-Site Scripting (XSS)",
                Category = "Tấn công Ứng dụng Web",
                Severity = "Critical",
                PatternDescription = "<script>, javascript:, onerror=, onload=, document.cookie, <iframe>",
                Recommendation = "Mã hóa dữ liệu đầu ra trên giao diện, kiểm tra lọc XSS và bổ sung Content-Security-Policy."
            },
            new Regex(
                @"(?:<\s*script\b|javascript\s*:|\bon(?:error|load|mouseover|focus)\s*=|document\.cookie|<\s*iframe\b|<\s*svg[^>]*\bonload\s*=)",
                RegexOptions.Compiled | RegexOptions.IgnoreCase,
                RegexTimeout),
            e => $"{e.TargetUrl} {e.UserAgent}"
        ),
        new(
            new IdsRuleDefinition
            {
                RuleId = "SID-1003",
                Name = "Path Traversal / Đọc tệp hệ thống (LFI)",
                Category = "Truy cập trái phép",
                Severity = "Critical",
                PatternDescription = "../../, ..\\..\\, /etc/passwd, /etc/shadow, win.ini, system32",
                Recommendation = "Chuẩn hóa đường dẫn tệp ở Server, không cho phép leo thư mục cha và chặn ngay IP nguồn."
            },
            new Regex(
                @"(?:\.\.(?:/|\\)\.\.|/etc/(?:passwd|shadow|hosts)|\\windows\\system32|\bwin\.ini\b|\bboot\.ini\b)",
                RegexOptions.Compiled | RegexOptions.IgnoreCase,
                RegexTimeout),
            e => e.TargetUrl
        ),
        new(
            new IdsRuleDefinition
            {
                RuleId = "SID-1004",
                Name = "Command Injection / RCE / Webshell",
                Category = "Thực thi mã từ xa",
                Severity = "Critical",
                PatternDescription = "cmd.exe, powershell -enc, /bin/bash, ; whoami/curl/wget, eval(base64_decode)",
                Recommendation = "Cách ly máy chủ nghi bị chèn lệnh ngay lập tức, kiểm tra tiến trình lạ và rà soát tệp tải lên."
            },
            new Regex(
                @"(?:(?:;|\|\||&&|\$\(|`)\s*(?:whoami|id\b|uname|cat\s+/|wget\s+http|curl\s+http|powershell|cmd\.exe|nc\b|/bin/(?:ba)?sh)|\bcmd\.exe\b|\bpowershell(?:\.exe)?\s+-e(?:nc(?:odedcommand)?)?\b|eval\s*\(\s*base64_decode)",
                RegexOptions.Compiled | RegexOptions.IgnoreCase,
                RegexTimeout),
            e => $"{e.TargetUrl} {e.UserAgent}"
        ),
        new(
            new IdsRuleDefinition
            {
                RuleId = "SID-1005",
                Name = "Log4Shell / JNDI Injection",
                Category = "Lỗ hổng Nghiêm trọng",
                Severity = "Critical",
                PatternDescription = "${jndi:ldap://...}, ${jndi:rmi://...}, ${jndi:dns://...}",
                Recommendation = "Cập nhật thư viện log trên máy chủ Java và chặn chuỗi JNDI tại Reverse Proxy/WAF."
            },
            new Regex(
                @"\$\{\s*jndi\s*:\s*(?:ldap|rmi|dns|iiop|nis)\s*://",
                RegexOptions.Compiled | RegexOptions.IgnoreCase,
                RegexTimeout),
            e => $"{e.TargetUrl} {e.UserAgent} {e.ProxyHeaderInfo}"
        ),
        new(
            new IdsRuleDefinition
            {
                RuleId = "SID-1006",
                Name = "Dò quét lỗ hổng / Đường dẫn nhạy cảm",
                Category = "Do thám (Recon)",
                Severity = "Warning",
                PatternDescription = "User-Agent công cụ quét (sqlmap, nikto, nmap, gobuster, nuclei) hoặc dò /.env, /.git, /wp-login, /phpmyadmin",
                Recommendation = "Chặn User-Agent quét tự động tại Nginx/Squid/Firewall và đảm bảo không lộ tệp .env/.git."
            },
            new Regex(
                @"(?:\b(?:sqlmap|nikto|nmap|masscan|dirbuster|gobuster|ffuf|wpscan|nuclei|hydra|acunetix|nessus|zgrab)\b|(?:^|[/?])\.(?:env|git(?:/|$)|svn/)|/(?:wp-login\.php|wp-admin|phpmyadmin|manager/html|cgi-bin/|xmlrpc\.php|actuator/(?:env|heapdump)))",
                RegexOptions.Compiled | RegexOptions.IgnoreCase,
                RegexTimeout),
            e => $"{e.TargetUrl} {e.UserAgent}"
        )
    };

    private static readonly IdsRuleDefinition ProxyRuleDefinition = new()
    {
        RuleId = "SID-1007",
        Name = "Proxy Tunneling / Vi phạm chính sách Squid",
        Category = "Giám sát Proxy",
        Severity = "Warning",
        PatternDescription = "CONNECT qua Proxy tới cổng lạ (không phải 443/8443) hoặc bị Squid chặn (TCP_DENIED)",
        Recommendation = "Kiểm tra ACL `Safe_ports` trên Squid Proxy để ngăn tạo đường hầm SSH/RDP/Tor trái phép."
    };

    private static readonly IdsRuleDefinition HeaderLeakRuleDefinition = new()
    {
        RuleId = "SID-1008",
        Name = "Bất thường Proxy Header (X-Forwarded-For / Via)",
        Category = "Rò rỉ & Giả mạo Proxy",
        Severity = "Warning",
        PatternDescription = "Log ghi nhận chuỗi Proxy trung gian Via/X-Forwarded-For hoặc nghi vấn giả mạo 127.0.0.1 từ IP ngoài",
        Recommendation = "Cấu hình Reverse Proxy chỉ tin cậy `X-Forwarded-For` từ Proxy nội bộ và xóa header nội bộ trước khi chuyển tiếp."
    };

    private static readonly IdsRuleDefinition SuricataRuleDefinition = new()
    {
        RuleId = "SID-1009",
        Name = "Cảnh báo từ Suricata IDS (eve.json)",
        Category = "IDS Mạng (Suricata)",
        Severity = "Critical",
        PatternDescription = "Bản ghi event_type=\"alert\" do Suricata IDS/IPS xuất trực tiếp từ gói tin mạng",
        Recommendation = "Kiểm tra cặp IP nguồn/đích và signature Suricata để xử lý ngay."
    };

    private static readonly IdsRuleDefinition[] AggregateRuleDefinitions =
    {
        new()
        {
            RuleId = "AGG-2001",
            Name = "Quét thư mục hàng loạt (Directory Busting)",
            Category = "Phân tích Hành vi",
            Severity = "Warning",
            PatternDescription = "Cùng 1 IP nguồn gây ra >= 15 phản hồi lỗi 404/403 trong tệp log",
            Recommendation = "Kích hoạt giới hạn tốc độ (Rate Limit) hoặc Fail2Ban đối với IP đang dò đường dẫn."
        },
        new()
        {
            RuleId = "AGG-2002",
            Name = "Nghi vấn Brute-Force / Tấn công DoS HTTP",
            Category = "Phân tích Hành vi",
            Severity = "Critical",
            PatternDescription = "Cùng 1 IP có >= 20 lỗi 401/403 hoặc gửi đột biến >= 60 request trong cửa sổ 60 giây",
            Recommendation = "Chặn tạm thời IP nguồn trên tường lửa/Gateway và kiểm tra nhật ký đăng nhập tài khoản."
        },
        new()
        {
            RuleId = "AGG-2003",
            Name = "Proxy chặn lặp lại (TCP_DENIED Spike)",
            Category = "Giám sát Proxy",
            Severity = "Warning",
            PatternDescription = "Cùng 1 máy trạm bị Squid Proxy chặn TCP_DENIED >= 5 lần liên tiếp",
            Recommendation = "Kiểm tra máy trạm đó có phần mềm tự động kết nối ra ngoài trái phép hoặc C2 Beacon hay không."
        }
    };

    public LogIdsService(IWebHostEnvironment env)
    {
        _selfAccessLogDirectory = Path.Combine(env.ContentRootPath, "App_Data", "logs");
        _selfAccessLogPath = Path.Combine(_selfAccessLogDirectory, "schoolnet-access.log");
        Directory.CreateDirectory(_selfAccessLogDirectory);
    }

    public string SelfAccessLogPath => _selfAccessLogPath;

    public List<IdsRuleDefinition> GetAllRules()
    {
        var list = SignatureSpecs.Select(s => s.Definition).ToList();
        list.Add(ProxyRuleDefinition);
        list.Add(HeaderLeakRuleDefinition);
        list.Add(SuricataRuleDefinition);
        list.AddRange(AggregateRuleDefinitions);
        return list;
    }

    public void AppendRealAccessLog(
        string clientIp,
        string method,
        string rawTarget,
        string protocol,
        int statusCode,
        long elapsedMs,
        string userAgent,
        string? xForwardedFor,
        string? viaHeader)
    {
        var safeIp = SanitizeLogToken(clientIp, "-");
        var safeMethod = SanitizeLogToken(method, "GET");
        var safeTarget = SanitizeLogToken(rawTarget, "/");
        var safeProto = SanitizeLogToken(protocol, "HTTP/1.1");
        var safeUa = SanitizeQuotedValue(userAgent);
        var ts = VietnamTimeHelper.NowVietnam().ToString("dd/MMM/yyyy:HH:mm:ss zzz", CultureInfo.InvariantCulture);

        var extra = new StringBuilder();
        if (!string.IsNullOrWhiteSpace(xForwardedFor))
        {
            extra.Append($" xff=\"{SanitizeQuotedValue(xForwardedFor)}\"");
        }
        if (!string.IsNullOrWhiteSpace(viaHeader))
        {
            extra.Append($" via=\"{SanitizeQuotedValue(viaHeader)}\"");
        }

        var line = $"{safeIp} - - [{ts}] \"{safeMethod} {safeTarget} {safeProto}\" {statusCode} {elapsedMs} \"-\" \"{safeUa}\"{extra}";

        lock (_writeLock)
        {
            Directory.CreateDirectory(_selfAccessLogDirectory);
            if (File.Exists(_selfAccessLogPath))
            {
                var info = new FileInfo(_selfAccessLogPath);
                if (info.Length >= MaxSelfAccessLogBytes)
                {
                    var backup = _selfAccessLogPath + ".1";
                    File.Move(_selfAccessLogPath, backup, overwrite: true);
                }
            }

            File.AppendAllText(_selfAccessLogPath, line + Environment.NewLine, Encoding.UTF8);
        }
    }

    public List<DiscoveredLogFile> DiscoverLocalLogFiles()
    {
        var results = new List<DiscoveredLogFile>();
        var seenPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void TryAddFile(string label, string path)
        {
            try
            {
                if (!File.Exists(path) || !seenPaths.Add(path))
                {
                    return;
                }

                var info = new FileInfo(path);
                results.Add(new DiscoveredLogFile
                {
                    Label = label,
                    FilePath = path,
                    SizeBytes = info.Length,
                    LastModifiedVn = VietnamTimeHelper.Format(info.LastWriteTimeUtc)
                });
            }
            catch
            {
                // Skip unreadable paths without failing discovery.
            }
        }

        if (File.Exists(_selfAccessLogPath))
        {
            TryAddFile("Nhật ký HTTP Thật của SchoolNetMonitor", _selfAccessLogPath);
        }

        var proxyLogPath = Path.Combine(_selfAccessLogDirectory, "schoolnet-proxy.log");
        if (File.Exists(proxyLogPath))
        {
            TryAddFile("Nhật ký Squid Forward Proxy (SchoolNetProxy)", proxyLogPath);
        }

        void ScanDirectory(string dir, string prefix, int maxFiles)
        {
            try
            {
                if (!Directory.Exists(dir))
                {
                    return;
                }

                var allowedExt = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
                {
                    ".log", ".txt", ".json", ".jsonl", ".csv"
                };

                var files = Directory.EnumerateFiles(dir, "*", SearchOption.AllDirectories)
                    .Where(f => allowedExt.Contains(Path.GetExtension(f)))
                    .Select(f => new FileInfo(f))
                    .OrderByDescending(f => f.LastWriteTimeUtc)
                    .Take(maxFiles);

                foreach (var f in files)
                {
                    TryAddFile($"{prefix}: {f.Name}", f.FullName);
                }
            }
            catch
            {
                // Ignore permission-restricted directories.
            }
        }

        ScanDirectory(_selfAccessLogDirectory, "App_Data Log", 8);
        ScanDirectory(@"C:\inetpub\logs\LogFiles", "IIS Server Log", 5);
        ScanDirectory(@"C:\nginx\logs", "Nginx Log", 4);
        ScanDirectory(@"C:\squid\var\log\squid", "Squid Proxy Log", 4);
        ScanDirectory(@"C:\xampp\apache\logs", "Apache Log", 4);

        return results;
    }

    public async Task<LogIdsAnalysisReport> AnalyzeLocalFileAsync(string filePath, CancellationToken ct = default)
    {
        var normalized = (filePath ?? string.Empty).Trim().Trim('"');
        if (string.IsNullOrWhiteSpace(normalized))
        {
            return CreateErrorReport("Đường dẫn tệp log trống", "Vui lòng chọn hoặc nhập đường dẫn tệp log thật trên máy.");
        }

        if (!File.Exists(normalized))
        {
            return CreateErrorReport(normalized, $"Không tìm thấy tệp log tại đường dẫn: {normalized}");
        }

        try
        {
            using var fs = new FileStream(normalized, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            return await AnalyzeStreamAsync(fs, normalized, ct);
        }
        catch (Exception ex)
        {
            return CreateErrorReport(normalized, $"Không thể đọc tệp log: {ex.Message}");
        }
    }

    public async Task<LogIdsAnalysisReport> AnalyzeUploadedFileAsync(Stream stream, string fileName, CancellationToken ct = default)
    {
        var safeName = Path.GetFileName(fileName ?? "uploaded.log");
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
            return CreateErrorReport(safeName, $"Lỗi phân tích tệp tải lên: {ex.Message}");
        }
    }

    public LogIdsAnalysisReport? GetCachedReport(string? reportId)
    {
        if (string.IsNullOrWhiteSpace(reportId))
        {
            return null;
        }

        return _reportCache.TryGetValue(reportId, out var report) ? report : null;
    }

    public byte[] BuildCsvReportBytes(LogIdsAnalysisReport report)
    {
        var sb = new StringBuilder();
        sb.AppendLine("Line,Timestamp,Format,SourceIp,Method,StatusCode,TargetUrl,RuleId,RuleName,Severity,Evidence,Recommendation");

        foreach (var f in report.Findings)
        {
            sb.AppendLine(string.Join(",",
                CsvCell(f.LineNumber.ToString(CultureInfo.InvariantCulture)),
                CsvCell(f.TimestampText),
                CsvCell(f.LogFormat),
                CsvCell(f.SourceIp),
                CsvCell(f.Method),
                CsvCell(f.StatusCode?.ToString(CultureInfo.InvariantCulture) ?? "-"),
                CsvCell(f.TargetUrl),
                CsvCell(f.RuleId),
                CsvCell(f.RuleName),
                CsvCell(f.Severity),
                CsvCell(f.Evidence),
                CsvCell(f.Recommendation)));
        }

        // UTF-8 with BOM so Excel displays Vietnamese characters cleanly.
        var preamble = Encoding.UTF8.GetPreamble();
        var body = Encoding.UTF8.GetBytes(sb.ToString());
        var result = new byte[preamble.Length + body.Length];
        Buffer.BlockCopy(preamble, 0, result, 0, preamble.Length);
        Buffer.BlockCopy(body, 0, result, preamble.Length, body.Length);
        return result;
    }

    private async Task<LogIdsAnalysisReport> AnalyzeStreamAsync(Stream stream, string sourceLabel, CancellationToken ct)
    {
        var sw = Stopwatch.StartNew();
        var report = new LogIdsAnalysisReport
        {
            SourceLabel = sourceLabel,
            AnalyzedAtVn = VietnamTimeHelper.Format(DateTime.UtcNow)
        };

        var detectedFormats = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var entries = new List<ParsedLogEntry>();
        string[]? iisFields = null;

        using var reader = new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: true, bufferSize: 16384, leaveOpen: true);

        while (!reader.EndOfStream && report.TotalLinesRead < MaxLinesPerAnalysis)
        {
            ct.ThrowIfCancellationRequested();
            var line = await reader.ReadLineAsync(ct);
            if (line == null)
            {
                break;
            }

            if (line.Contains('\0'))
            {
                return CreateErrorReport(sourceLabel, "Tệp chứa dữ liệu nhị phân (không phải log văn bản thuần). Vui lòng chọn tệp .log, .txt, .json hoặc .csv.");
            }

            report.TotalLinesRead++;
            var trimmed = line.Trim();
            if (string.IsNullOrEmpty(trimmed))
            {
                continue;
            }

            if (trimmed.StartsWith("#Fields:", StringComparison.OrdinalIgnoreCase))
            {
                iisFields = trimmed.Substring("#Fields:".Length)
                    .Trim()
                    .Split(' ', StringSplitOptions.RemoveEmptyEntries);
                continue;
            }

            if (trimmed.StartsWith('#'))
            {
                continue;
            }

            var entry = ParseLogLine(trimmed, report.TotalLinesRead, iisFields);
            entries.Add(entry);
            detectedFormats.Add(entry.Format);
        }

        if (report.TotalLinesRead == 0)
        {
            return CreateErrorReport(sourceLabel, "Tệp log hiện đang trống (0 dòng). Hãy gửi một vài truy cập hoặc chọn tệp log có dữ liệu.");
        }

        EvaluateParsedEntries(entries, detectedFormats, report);

        sw.Stop();
        report.AnalysisDurationMs = sw.ElapsedMilliseconds;
        CacheReport(report);
        return report;
    }

    private static void EvaluateParsedEntries(
        List<ParsedLogEntry> entries,
        HashSet<string> detectedFormats,
        LogIdsAnalysisReport report)
    {
        report.ParsedEntriesCount = entries.Count;
        report.DetectedFormats = detectedFormats.OrderBy(f => f).ToList();

        var findings = new List<LogIdsFinding>();
        var suspiciousLineSet = new HashSet<int>();
        var ipStats = new Dictionary<string, IpAccumulator>(StringComparer.OrdinalIgnoreCase);
        var statusBuckets = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase)
        {
            ["2xx"] = 0,
            ["3xx"] = 0,
            ["4xx"] = 0,
            ["5xx"] = 0
        };

        foreach (var entry in entries)
        {
            if (entry.StatusCode is int code)
            {
                var bucket = (code / 100) switch
                {
                    2 => "2xx",
                    3 => "3xx",
                    4 => "4xx",
                    5 => "5xx",
                    _ => "Khác"
                };
                statusBuckets[bucket] = statusBuckets.GetValueOrDefault(bucket) + 1;
            }

            if (entry.ResultTag.Contains("DENIED", StringComparison.OrdinalIgnoreCase))
            {
                report.ProxyDeniedCount++;
            }

            if (!string.IsNullOrWhiteSpace(entry.ProxyHeaderInfo))
            {
                report.ProxyHeaderLeakCount++;
            }

            if (!string.IsNullOrWhiteSpace(entry.SourceIp) && entry.SourceIp != "-")
            {
                if (!ipStats.TryGetValue(entry.SourceIp, out var acc))
                {
                    acc = new IpAccumulator(entry.SourceIp);
                    ipStats[entry.SourceIp] = acc;
                }
                acc.RecordEntry(entry);
            }

            var lineFindings = EvaluateEntrySignatures(entry);
            if (lineFindings.Count > 0)
            {
                suspiciousLineSet.Add(entry.LineNumber);
                if (!string.IsNullOrWhiteSpace(entry.SourceIp) && ipStats.TryGetValue(entry.SourceIp, out var acc))
                {
                    acc.RecordFindings(lineFindings);
                }

                foreach (var f in lineFindings)
                {
                    findings.Add(f);
                }
            }
        }

        // Stateful aggregate detection across the parsed log
        foreach (var acc in ipStats.Values)
        {
            var aggFindings = EvaluateIpAggregateRules(acc);
            foreach (var f in aggFindings)
            {
                acc.RecordFindings(new[] { f });
                findings.Add(f);
            }
        }

        report.UniqueSourceIpsCount = ipStats.Count;
        report.SuspiciousEntriesCount = suspiciousLineSet.Count;
        report.CleanEntriesCount = Math.Max(0, report.ParsedEntriesCount - report.SuspiciousEntriesCount);
        report.CriticalFindingsCount = findings.Count(f => f.Severity == "Critical");
        report.WarningFindingsCount = findings.Count(f => f.Severity == "Warning");
        report.StatusBucketCounts = statusBuckets;

        report.RuleBreakdown = findings
            .GroupBy(f => new { f.RuleId, f.RuleName, f.Severity })
            .Select(g => new RuleBreakdownItem
            {
                RuleId = g.Key.RuleId,
                RuleName = g.Key.RuleName,
                Severity = g.Key.Severity,
                Count = g.Count()
            })
            .OrderByDescending(r => r.Severity == "Critical")
            .ThenByDescending(r => r.Count)
            .ToList();

        report.TopOffenders = ipStats.Values
            .OrderByDescending(a => a.SuspiciousCount)
            .ThenByDescending(a => a.Error4xx5xxCount)
            .ThenByDescending(a => a.TotalRequests)
            .Take(10)
            .Select(a => a.ToSummary())
            .ToList();

        report.Findings = findings
            .OrderByDescending(f => f.Severity == "Critical")
            .ThenBy(f => f.LineNumber)
            .Take(MaxFindingsStored)
            .ToList();
    }

    private static List<LogIdsFinding> EvaluateEntrySignatures(ParsedLogEntry entry)
    {
        var matched = new List<LogIdsFinding>();
        var decodedUrl = MultiPassUrlDecode(entry.TargetUrl);
        var decodedAgent = MultiPassUrlDecode(entry.UserAgent);
        var evalEntry = entry.TargetUrl == decodedUrl && entry.UserAgent == decodedAgent
            ? entry
            : new ParsedLogEntry
            {
                LineNumber = entry.LineNumber,
                Format = entry.Format,
                TimestampText = entry.TimestampText,
                SourceIp = entry.SourceIp,
                Method = entry.Method,
                TargetUrl = decodedUrl,
                StatusCode = entry.StatusCode,
                ResultTag = entry.ResultTag,
                UserAgent = decodedAgent,
                ProxyHeaderInfo = entry.ProxyHeaderInfo,
                RawLine = entry.RawLine
            };

        foreach (var spec in SignatureSpecs)
        {
            var textToCheck = spec.TargetSelector(evalEntry);
            if (string.IsNullOrWhiteSpace(textToCheck))
            {
                continue;
            }

            try
            {
                var m = spec.Pattern.Match(textToCheck);
                if (m.Success)
                {
                    matched.Add(BuildFinding(entry, spec.Definition, $"Khớp mẫu: {Truncate(m.Value, 90)}"));
                }
            }
            catch (RegexMatchTimeoutException)
            {
                // Skip overly complex pathological line safely.
            }
        }

        // Proxy tunneling / Squid policy rule (SID-1007)
        if (IsProxyAnomaly(entry, out var proxyEvidence))
        {
            matched.Add(BuildFinding(entry, ProxyRuleDefinition, proxyEvidence));
        }

        // Proxy header leak / spoofing indicator (SID-1008)
        if (!string.IsNullOrWhiteSpace(entry.ProxyHeaderInfo) && IsProxyHeaderSuspicious(entry, out var headerEvidence))
        {
            matched.Add(BuildFinding(entry, HeaderLeakRuleDefinition, headerEvidence));
        }

        // Suricata EVE native alert passthrough (SID-1009)
        if (!string.IsNullOrWhiteSpace(entry.SuricataSignature))
        {
            var sev = entry.SuricataSeverityText == "1" ? "Critical" : "Warning";
            var rule = new IdsRuleDefinition
            {
                RuleId = SuricataRuleDefinition.RuleId,
                Name = entry.SuricataSignature,
                Category = string.IsNullOrWhiteSpace(entry.SuricataCategory) ? SuricataRuleDefinition.Category : entry.SuricataCategory,
                Severity = sev,
                Recommendation = SuricataRuleDefinition.Recommendation
            };
            matched.Add(BuildFinding(entry, rule, $"Suricata {entry.SuricataCategory} (Severity {entry.SuricataSeverityText})"));
        }

        return matched;
    }

    private static List<LogIdsFinding> EvaluateIpAggregateRules(IpAccumulator acc)
    {
        var list = new List<LogIdsFinding>();

        if (acc.NotFoundOrForbiddenCount >= 15)
        {
            var sev = acc.NotFoundOrForbiddenCount >= 50 ? "Critical" : "Warning";
            list.Add(new LogIdsFinding
            {
                LineNumber = acc.LastLineNumber,
                TimestampText = acc.LastTimestampText,
                LogFormat = "Aggregate",
                SourceIp = acc.Ip,
                Method = "MULTI",
                TargetUrl = $"{acc.NotFoundOrForbiddenCount} lỗi 404/403",
                StatusCode = 404,
                RuleId = AggregateRuleDefinitions[0].RuleId,
                RuleName = AggregateRuleDefinitions[0].Name,
                Category = AggregateRuleDefinitions[0].Category,
                Severity = sev,
                Evidence = $"IP {acc.Ip} gặp {acc.NotFoundOrForbiddenCount} mã 404/403 trên {acc.TotalRequests} request.",
                Recommendation = AggregateRuleDefinitions[0].Recommendation
            });
        }

        var burstCount = acc.MaxRequestsIn60s();
        if (acc.UnauthorizedCount >= 20 || burstCount >= 60)
        {
            list.Add(new LogIdsFinding
            {
                LineNumber = acc.LastLineNumber,
                TimestampText = acc.LastTimestampText,
                LogFormat = "Aggregate",
                SourceIp = acc.Ip,
                Method = "BURST",
                TargetUrl = $"{acc.UnauthorizedCount} lỗi 401/403 | max {burstCount} req/60s",
                StatusCode = acc.UnauthorizedCount >= 20 ? 401 : null,
                RuleId = AggregateRuleDefinitions[1].RuleId,
                RuleName = AggregateRuleDefinitions[1].Name,
                Category = AggregateRuleDefinitions[1].Category,
                Severity = "Critical",
                Evidence = $"IP {acc.Ip}: {acc.UnauthorizedCount} lần 401/403, đỉnh tốc độ {burstCount} request/60s.",
                Recommendation = AggregateRuleDefinitions[1].Recommendation
            });
        }

        if (acc.ProxyDeniedCount >= 5)
        {
            list.Add(new LogIdsFinding
            {
                LineNumber = acc.LastLineNumber,
                TimestampText = acc.LastTimestampText,
                LogFormat = "Squid/Proxy",
                SourceIp = acc.Ip,
                Method = "PROXY",
                TargetUrl = $"{acc.ProxyDeniedCount} lần TCP_DENIED",
                StatusCode = 403,
                RuleId = AggregateRuleDefinitions[2].RuleId,
                RuleName = AggregateRuleDefinitions[2].Name,
                Category = AggregateRuleDefinitions[2].Category,
                Severity = "Warning",
                Evidence = $"IP {acc.Ip} bị Proxy từ chối {acc.ProxyDeniedCount} lần (TCP_DENIED).",
                Recommendation = AggregateRuleDefinitions[2].Recommendation
            });
        }

        return list;
    }

    private static bool IsProxyAnomaly(ParsedLogEntry entry, out string evidence)
    {
        evidence = string.Empty;
        if (entry.ResultTag.Contains("DENIED", StringComparison.OrdinalIgnoreCase))
        {
            evidence = $"Proxy chặn: {entry.ResultTag} → {Truncate(entry.TargetUrl, 80)}";
            return true;
        }

        if (string.Equals(entry.Method, "CONNECT", StringComparison.OrdinalIgnoreCase))
        {
            var m = NonStandardConnectPortRegex.Match(entry.TargetUrl);
            if (m.Success && int.TryParse(m.Groups["port"].Value, out var port) && port != 443 && port != 8443)
            {
                evidence = $"HTTP CONNECT qua cổng bất thường :{port} ({Truncate(entry.TargetUrl, 70)})";
                return true;
            }
        }

        return false;
    }

    private static bool IsProxyHeaderSuspicious(ParsedLogEntry entry, out string evidence)
    {
        evidence = string.Empty;
        var info = entry.ProxyHeaderInfo;
        var sourceIsLoopback = IPAddress.TryParse(entry.SourceIp, out var ip) && IPAddress.IsLoopback(ip);

        if (!sourceIsLoopback && info.Contains("127.0.0.1", StringComparison.Ordinal))
        {
            evidence = $"Nghi vấn giả mạo 127.0.0.1 trong Proxy header ({Truncate(info, 80)})";
            return true;
        }

        if (info.Contains("via=", StringComparison.OrdinalIgnoreCase) || info.Contains("xff=", StringComparison.OrdinalIgnoreCase))
        {
            evidence = $"Log ghi nhận chuyển tiếp Proxy: {Truncate(info, 90)}";
            return true;
        }

        return false;
    }

    private static ParsedLogEntry ParseLogLine(string line, int lineNumber, string[]? iisFields)
    {
        if (line.StartsWith('{') && line.EndsWith('}'))
        {
            var suricata = TryParseSuricataJson(line, lineNumber);
            if (suricata != null)
            {
                return suricata;
            }
        }

        if (iisFields != null && iisFields.Length > 0)
        {
            var iis = TryParseIisW3c(line, lineNumber, iisFields);
            if (iis != null)
            {
                return iis;
            }
        }

        var squid = TryParseSquidLog(line, lineNumber);
        if (squid != null)
        {
            return squid;
        }

        var combined = TryParseCombinedLog(line, lineNumber);
        if (combined != null)
        {
            return combined;
        }

        return TryParseFallback(line, lineNumber);
    }

    private static ParsedLogEntry? TryParseCombinedLog(string line, int lineNumber)
    {
        var m = CombinedLogRegex.Match(line);
        if (!m.Success)
        {
            return null;
        }

        var tsText = m.Groups["ts"].Value;
        DateTime? tsUtc = null;
        if (DateTimeOffset.TryParseExact(tsText, "dd/MMM/yyyy:HH:mm:ss zzz", CultureInfo.InvariantCulture, DateTimeStyles.None, out var dto))
        {
            tsUtc = dto.UtcDateTime;
        }

        var tail = m.Groups["tail"].Value;
        var proxyParts = new List<string>();
        var xffMatch = ProxyTailXffRegex.Match(tail);
        if (xffMatch.Success)
        {
            proxyParts.Add($"xff={xffMatch.Groups["xff"].Value}");
        }
        var viaMatch = ProxyTailViaRegex.Match(tail);
        if (viaMatch.Success)
        {
            proxyParts.Add($"via={viaMatch.Groups["via"].Value}");
        }

        _ = int.TryParse(m.Groups["status"].Value, out var status);

        return new ParsedLogEntry
        {
            LineNumber = lineNumber,
            Format = "Nginx/Apache Combined",
            TimestampText = tsText,
            TimestampUtc = tsUtc,
            SourceIp = m.Groups["ip"].Value,
            Method = m.Groups["method"].Value.ToUpperInvariant(),
            TargetUrl = m.Groups["target"].Value,
            StatusCode = status > 0 ? status : null,
            UserAgent = m.Groups["ua"].Value,
            ProxyHeaderInfo = string.Join(" ", proxyParts),
            RawLine = line
        };
    }

    private static ParsedLogEntry? TryParseSquidLog(string line, int lineNumber)
    {
        var m = SquidLogRegex.Match(line);
        if (!m.Success)
        {
            return null;
        }

        DateTime? tsUtc = null;
        var tsText = m.Groups["ts"].Value;
        if (double.TryParse(tsText, NumberStyles.Float, CultureInfo.InvariantCulture, out var unixSeconds))
        {
            try
            {
                tsUtc = DateTimeOffset.FromUnixTimeSeconds((long)unixSeconds).UtcDateTime;
                tsText = VietnamTimeHelper.Format(tsUtc.Value);
            }
            catch
            {
                // Keep raw timestamp text if out of range.
            }
        }

        _ = int.TryParse(m.Groups["status"].Value, out var status);

        return new ParsedLogEntry
        {
            LineNumber = lineNumber,
            Format = "Squid Proxy",
            TimestampText = tsText,
            TimestampUtc = tsUtc,
            SourceIp = m.Groups["ip"].Value,
            Method = m.Groups["method"].Value.ToUpperInvariant(),
            TargetUrl = m.Groups["url"].Value,
            StatusCode = status > 0 ? status : null,
            ResultTag = m.Groups["tag"].Value,
            RawLine = line
        };
    }

    private static ParsedLogEntry? TryParseIisW3c(string line, int lineNumber, string[] fields)
    {
        var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < fields.Length)
        {
            return null;
        }

        string GetField(string name)
        {
            var idx = Array.FindIndex(fields, f => string.Equals(f, name, StringComparison.OrdinalIgnoreCase));
            return idx >= 0 && idx < parts.Length ? parts[idx] : string.Empty;
        }

        var date = GetField("date");
        var time = GetField("time");
        var stem = GetField("cs-uri-stem");
        var query = GetField("cs-uri-query");
        var url = string.IsNullOrEmpty(query) || query == "-" ? stem : $"{stem}?{query}";

        DateTime? tsUtc = null;
        if (DateTime.TryParse($"{date} {time}", CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var dt))
        {
            tsUtc = dt;
        }

        _ = int.TryParse(GetField("sc-status"), out var status);

        return new ParsedLogEntry
        {
            LineNumber = lineNumber,
            Format = "IIS W3C",
            TimestampText = string.IsNullOrEmpty(date) ? "-" : $"{date} {time}",
            TimestampUtc = tsUtc,
            SourceIp = string.IsNullOrEmpty(GetField("c-ip")) ? "-" : GetField("c-ip"),
            Method = string.IsNullOrEmpty(GetField("cs-method")) ? "-" : GetField("cs-method"),
            TargetUrl = url,
            StatusCode = status > 0 ? status : null,
            UserAgent = GetField("cs(User-Agent)").Replace('+', ' '),
            RawLine = line
        };
    }

    private static ParsedLogEntry? TryParseSuricataJson(string line, int lineNumber)
    {
        try
        {
            using var doc = JsonDocument.Parse(line);
            var root = doc.RootElement;

            var tsText = ReadJsonString(root, "timestamp");
            DateTime? tsUtc = null;
            if (DateTimeOffset.TryParse(tsText, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var dto))
            {
                tsUtc = dto.UtcDateTime;
                tsText = VietnamTimeHelper.Format(tsUtc.Value);
            }

            var srcIp = ReadJsonString(root, "src_ip");
            var eventType = ReadJsonString(root, "event_type");
            var method = string.IsNullOrEmpty(eventType) ? "EVENT" : eventType.ToUpperInvariant();
            var url = string.Empty;
            var ua = string.Empty;
            int? status = null;
            var sig = string.Empty;
            var cat = string.Empty;
            var sev = string.Empty;

            if (root.TryGetProperty("http", out var httpEl) && httpEl.ValueKind == JsonValueKind.Object)
            {
                var httpMethod = ReadJsonString(httpEl, "http_method");
                if (!string.IsNullOrEmpty(httpMethod))
                {
                    method = httpMethod.ToUpperInvariant();
                }

                var host = ReadJsonString(httpEl, "hostname");
                var path = ReadJsonString(httpEl, "url");
                url = string.IsNullOrEmpty(host) ? path : $"{host}{path}";
                ua = ReadJsonString(httpEl, "http_user_agent");

                if (httpEl.TryGetProperty("status", out var stEl) && stEl.TryGetInt32(out var stCode))
                {
                    status = stCode;
                }
            }
            else if (root.TryGetProperty("dns", out var dnsEl) && dnsEl.ValueKind == JsonValueKind.Object)
            {
                url = ReadJsonString(dnsEl, "rrname");
            }
            else
            {
                var destIp = ReadJsonString(root, "dest_ip");
                var destPort = root.TryGetProperty("dest_port", out var dpEl) && dpEl.TryGetInt32(out var dp) ? $":{dp}" : string.Empty;
                url = $"{destIp}{destPort}";
            }

            if (root.TryGetProperty("alert", out var alertEl) && alertEl.ValueKind == JsonValueKind.Object)
            {
                sig = ReadJsonString(alertEl, "signature");
                cat = ReadJsonString(alertEl, "category");
                if (alertEl.TryGetProperty("severity", out var sEl) && sEl.TryGetInt32(out var sNum))
                {
                    sev = sNum.ToString(CultureInfo.InvariantCulture);
                }
            }

            return new ParsedLogEntry
            {
                LineNumber = lineNumber,
                Format = "Suricata EVE JSON",
                TimestampText = string.IsNullOrEmpty(tsText) ? "-" : tsText,
                TimestampUtc = tsUtc,
                SourceIp = string.IsNullOrEmpty(srcIp) ? "-" : srcIp,
                Method = method,
                TargetUrl = url,
                StatusCode = status,
                UserAgent = ua,
                SuricataSignature = sig,
                SuricataCategory = cat,
                SuricataSeverityText = sev,
                RawLine = line
            };
        }
        catch
        {
            return null;
        }
    }

    private static ParsedLogEntry TryParseFallback(string line, int lineNumber)
    {
        var m = FallbackHttpRegex.Match(line);
        if (m.Success)
        {
            return new ParsedLogEntry
            {
                LineNumber = lineNumber,
                Format = "HTTP Text",
                SourceIp = m.Groups["ip"].Value,
                Method = m.Groups["method"].Value.ToUpperInvariant(),
                TargetUrl = m.Groups["url"].Value,
                RawLine = line
            };
        }

        return new ParsedLogEntry
        {
            LineNumber = lineNumber,
            Format = "Raw Text",
            TargetUrl = line,
            RawLine = line
        };
    }

    private static LogIdsFinding BuildFinding(ParsedLogEntry entry, IdsRuleDefinition rule, string evidence) => new()
    {
        LineNumber = entry.LineNumber,
        TimestampText = entry.TimestampText,
        LogFormat = entry.Format,
        SourceIp = entry.SourceIp,
        Method = entry.Method,
        TargetUrl = Truncate(entry.TargetUrl, 160),
        StatusCode = entry.StatusCode,
        RuleId = rule.RuleId,
        RuleName = rule.Name,
        Category = rule.Category,
        Severity = rule.Severity,
        Evidence = evidence,
        Recommendation = rule.Recommendation
    };

    private static LogIdsAnalysisReport CreateErrorReport(string sourceLabel, string errorMessage) => new()
    {
        SourceLabel = sourceLabel,
        AnalyzedAtVn = VietnamTimeHelper.Format(DateTime.UtcNow),
        ErrorMessage = errorMessage
    };

    private void CacheReport(LogIdsAnalysisReport report)
    {
        _reportCache[report.ReportId] = report;
        _reportCacheOrder.Enqueue(report.ReportId);
        while (_reportCacheOrder.Count > 5 && _reportCacheOrder.TryDequeue(out var oldestId))
        {
            _reportCache.TryRemove(oldestId, out _);
        }
    }

    private static string MultiPassUrlDecode(string input)
    {
        if (string.IsNullOrEmpty(input))
        {
            return string.Empty;
        }

        var current = input;
        for (var i = 0; i < 2; i++)
        {
            try
            {
                var next = Uri.UnescapeDataString(current.Replace('+', ' '));
                if (next == current)
                {
                    break;
                }
                current = next;
            }
            catch
            {
                break;
            }
        }
        return current;
    }

    private static string ReadJsonString(JsonElement el, string prop)
        => el.TryGetProperty(prop, out var val) && val.ValueKind == JsonValueKind.String
            ? val.GetString() ?? string.Empty
            : string.Empty;

    private static string SanitizeLogToken(string value, string fallback)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return fallback;
        }

        return value.Replace('\r', '_').Replace('\n', '_').Replace(' ', '_');
    }

    private static string SanitizeQuotedValue(string value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return "-";
        }

        return value.Replace('\r', ' ').Replace('\n', ' ').Replace('"', '\'');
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

    private sealed class IpAccumulator
    {
        private readonly List<DateTime> _timestamps = new();
        private readonly Dictionary<string, int> _ruleCounts = new(StringComparer.OrdinalIgnoreCase);

        public IpAccumulator(string ip)
        {
            Ip = ip;
        }

        public string Ip { get; }
        public int TotalRequests { get; private set; }
        public int SuspiciousCount { get; private set; }
        public int Error4xx5xxCount { get; private set; }
        public int NotFoundOrForbiddenCount { get; private set; }
        public int UnauthorizedCount { get; private set; }
        public int ProxyDeniedCount { get; private set; }
        public int LastLineNumber { get; private set; }
        public string LastTimestampText { get; private set; } = "-";

        public void RecordEntry(ParsedLogEntry entry)
        {
            TotalRequests++;
            LastLineNumber = entry.LineNumber;
            LastTimestampText = entry.TimestampText;

            if (entry.TimestampUtc.HasValue)
            {
                _timestamps.Add(entry.TimestampUtc.Value);
            }

            if (entry.StatusCode is int code)
            {
                if (code >= 400)
                {
                    Error4xx5xxCount++;
                }
                if (code == 404 || code == 403)
                {
                    NotFoundOrForbiddenCount++;
                }
                if (code == 401 || code == 403)
                {
                    UnauthorizedCount++;
                }
            }

            if (entry.ResultTag.Contains("DENIED", StringComparison.OrdinalIgnoreCase))
            {
                ProxyDeniedCount++;
            }
        }

        public void RecordFindings(IEnumerable<LogIdsFinding> findings)
        {
            var any = false;
            foreach (var f in findings)
            {
                any = true;
                var label = $"{f.RuleId} ({f.RuleName})";
                _ruleCounts[label] = _ruleCounts.GetValueOrDefault(label) + 1;
            }
            if (any)
            {
                SuspiciousCount++;
            }
        }

        public int MaxRequestsIn60s()
        {
            if (_timestamps.Count < 2)
            {
                return _timestamps.Count;
            }

            _timestamps.Sort();
            var maxWindow = 0;
            var left = 0;
            for (var right = 0; right < _timestamps.Count; right++)
            {
                while ((_timestamps[right] - _timestamps[left]).TotalSeconds > 60)
                {
                    left++;
                }
                var span = right - left + 1;
                if (span > maxWindow)
                {
                    maxWindow = span;
                }
            }
            return maxWindow;
        }

        public IpSummaryItem ToSummary()
        {
            var topRule = _ruleCounts.Count > 0
                ? _ruleCounts.OrderByDescending(kv => kv.Value).First().Key
                : "-";

            return new IpSummaryItem
            {
                IpAddress = Ip,
                TotalRequests = TotalRequests,
                SuspiciousCount = SuspiciousCount,
                Error4xx5xxCount = Error4xx5xxCount,
                TopRule = topRule
            };
        }
    }
}
