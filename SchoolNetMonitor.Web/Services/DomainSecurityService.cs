using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using SchoolNetMonitor.Web.Models;

namespace SchoolNetMonitor.Web.Services;

public class DomainSecurityService
{
    private const ushort TypeA = 1;
    private const ushort TypeNs = 2;
    private const ushort TypeSoa = 6;
    private const ushort TypeMx = 15;
    private const ushort TypeTxt = 16;
    private const ushort TypeAaaa = 28;
    private const ushort TypeCaa = 257;

    private static readonly string[] DefaultDkimSelectors =
    {
        "google", "default", "selector1", "selector2", "k1", "mail"
    };

    private static readonly Regex ValidDomainRegex = new(
        @"^(?=.{3,253}$)(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        TimeSpan.FromMilliseconds(100));

    private readonly RealNetworkInspectorService _inspector;

    public DomainSecurityService(RealNetworkInspectorService inspector)
    {
        _inspector = inspector;
    }

    public sealed record DnsQueryResult(
        bool Success,
        int RCode,
        string RCodeName,
        double LatencyMs,
        List<string> Values,
        string ErrorMessage);

    public async Task<DomainSecurityReport> AuditDomainAsync(
        string rawDomain,
        string? customDkimSelector = null,
        CancellationToken ct = default)
    {
        var sw = Stopwatch.StartNew();
        var domain = NormalizeDomain(rawDomain);
        var report = new DomainSecurityReport
        {
            Domain = domain,
            AuditedAtVn = VietnamTimeHelper.Format(DateTime.UtcNow)
        };

        if (string.IsNullOrWhiteSpace(domain) || !ValidDomainRegex.IsMatch(domain))
        {
            report.ErrorMessage = "Tên miền không hợp lệ. Vui lòng nhập dạng chuẩn như hust.edu.vn, uit.edu.vn hoặc google.com.";
            return report;
        }

        var profile = _inspector.GetActiveNetworkProfile();
        var localDns = profile.DnsServers
            .FirstOrDefault(ip => IPAddress.TryParse(ip, out var a) && a.AddressFamily == AddressFamily.InterNetwork);

        var resolvers = new List<(string Label, string ServerIp)>();
        if (!string.IsNullOrWhiteSpace(localDns))
        {
            resolvers.Add(($"DNS Nội bộ / ISP ({localDns})", localDns));
        }
        resolvers.Add(("Google Public DNS (8.8.8.8)", "8.8.8.8"));
        resolvers.Add(("Cloudflare Public DNS (1.1.1.1)", "1.1.1.1"));

        var primaryServer = "8.8.8.8";
        var fallbackServer = !string.IsNullOrWhiteSpace(localDns) ? localDns : "1.1.1.1";

        // 1. Parallel Multi-Resolver A & AAAA Queries
        var resolverTasks = resolvers.Select(async r =>
        {
            var aTask = QueryDnsAsync(r.ServerIp, domain, TypeA, ct);
            var aaaaTask = QueryDnsAsync(r.ServerIp, domain, TypeAaaa, ct);
            await Task.WhenAll(aTask, aaaaTask);
            var aRes = aTask.Result;
            var aaaaRes = aaaaTask.Result;

            return new DnsResolverComparison
            {
                Label = r.Label,
                ServerIp = r.ServerIp,
                Success = aRes.Success || aaaaRes.Success,
                LatencyMs = aRes.Success ? aRes.LatencyMs : aaaaRes.LatencyMs,
                RCodeName = aRes.Success ? aRes.RCodeName : aaaaRes.RCodeName,
                ARecords = aRes.Values.OrderBy(x => x).ToList(),
                AaaaRecords = aaaaRes.Values.OrderBy(x => x).ToList(),
                ErrorMessage = aRes.Success ? string.Empty : aRes.ErrorMessage
            };
        }).ToList();

        // 2. Email & Domain DNS Records (MX, TXT, DMARC TXT, NS, SOA, CAA)
        var mxTask = QueryWithFallbackAsync(domain, TypeMx, primaryServer, fallbackServer, ct);
        var txtTask = QueryWithFallbackAsync(domain, TypeTxt, primaryServer, fallbackServer, ct);
        var dmarcTask = QueryWithFallbackAsync($"_dmarc.{domain}", TypeTxt, primaryServer, fallbackServer, ct);
        var nsTask = QueryWithFallbackAsync(domain, TypeNs, primaryServer, fallbackServer, ct);
        var soaTask = QueryWithFallbackAsync(domain, TypeSoa, primaryServer, fallbackServer, ct);
        var caaTask = QueryWithFallbackAsync(domain, TypeCaa, primaryServer, fallbackServer, ct);

        // 3. DKIM selectors probe
        var selectors = DefaultDkimSelectors.ToList();
        var cleanCustom = Regex.Replace((customDkimSelector ?? string.Empty).Trim().ToLowerInvariant(), @"[^a-z0-9._\-]", "");
        if (!string.IsNullOrWhiteSpace(cleanCustom) && !selectors.Contains(cleanCustom, StringComparer.OrdinalIgnoreCase))
        {
            selectors.Insert(0, cleanCustom);
        }

        var dkimTasks = selectors.Select(async sel =>
        {
            var host = $"{sel}._domainkey.{domain}";
            var res = await QueryWithFallbackAsync(host, TypeTxt, primaryServer, fallbackServer, ct);
            var dkimTxt = res.Values.FirstOrDefault(v =>
                v.Contains("v=DKIM1", StringComparison.OrdinalIgnoreCase)
                || v.Contains("p=", StringComparison.OrdinalIgnoreCase));

            return new DkimSelectorResult
            {
                Selector = sel,
                QueryHost = host,
                Found = !string.IsNullOrEmpty(dkimTxt),
                RecordSnippet = string.IsNullOrEmpty(dkimTxt)
                    ? string.Empty
                    : (dkimTxt.Length > 110 ? dkimTxt[..107] + "..." : dkimTxt)
            };
        }).ToList();

        // 4. NXDOMAIN Hijacking test (guaranteed nonexistent random label)
        var randomSub = $"nxcheck-{Guid.NewGuid():N}"[..20];
        var nxHost = $"{randomSub}.{domain}";
        report.NxDomainCheckHost = nxHost;
        var nxLocalTask = !string.IsNullOrWhiteSpace(localDns)
            ? QueryDnsAsync(localDns, nxHost, TypeA, ct)
            : Task.FromResult(new DnsQueryResult(false, -1, "-", 0, new List<string>(), "Không có DNS nội bộ"));
        var nxGoogleTask = QueryDnsAsync("8.8.8.8", nxHost, TypeA, ct);

        await Task.WhenAll(
            Task.WhenAll(resolverTasks),
            mxTask, txtTask, dmarcTask, nsTask, soaTask, caaTask,
            Task.WhenAll(dkimTasks),
            nxLocalTask, nxGoogleTask);

        report.ResolverComparisons = resolverTasks.Select(t => t.Result).ToList();
        report.MxRecords = mxTask.Result.Values;
        report.AllTxtRecords = txtTask.Result.Values;
        report.NsRecords = nsTask.Result.Values;
        report.SoaSummary = soaTask.Result.Values.FirstOrDefault() ?? string.Empty;
        report.CaaRecords = caaTask.Result.Values;
        report.DkimSelectors = dkimTasks.Select(t => t.Result).ToList();

        var anyResolverSucceeded = report.ResolverComparisons.Any(r => r.Success);

        // Evaluate 6 structured security checks (total max 100 pts)
        var spfCheck = EvaluateSpf(txtTask.Result, anyResolverSucceeded);
        var dmarcCheck = EvaluateDmarc(dmarcTask.Result, anyResolverSucceeded);
        var dkimCheck = EvaluateDkim(report.DkimSelectors, anyResolverSucceeded);
        var caaCheck = EvaluateCaa(caaTask.Result, anyResolverSucceeded);
        var consistencyCheck = EvaluateDnsConsistency(report);
        var nxCheck = EvaluateNxDomainHijack(report, nxLocalTask.Result, nxGoogleTask.Result, localDns);

        report.Checks = new List<DomainSecurityCheckItem>
        {
            spfCheck,
            dmarcCheck,
            dkimCheck,
            caaCheck,
            consistencyCheck,
            nxCheck
        };

        report.OverallScore = report.Checks.Sum(c => c.ScoreAwarded);
        report.Grade = report.OverallScore switch
        {
            >= 90 => "A",
            >= 75 => "B",
            >= 55 => "C",
            >= 35 => "D",
            _ => "F"
        };

        report.OverallVerdict = !anyResolverSucceeded
            ? "Không thể truy vấn máy chủ DNS (mất kết nối Internet hoặc UDP/TCP cổng 53 bị chặn)."
            : report.OverallScore switch
            {
                >= 90 => "Rất an toàn — Tên miền được bảo vệ tốt trước giả mạo Email (Phishing) và bất thường DNS.",
                >= 75 => "Khá an toàn — Đã có các lớp bảo vệ cơ bản, nên siết chặt thêm chính sách còn thiếu.",
                >= 55 => "Trung bình — Còn nguy cơ bị lợi dụng giả mạo Email hoặc thiếu bản ghi kiểm soát chứng chỉ.",
                _ => "Nguy cơ cao — Tên miền thiếu cơ chế chống giả mạo Email (SPF/DMARC) hoặc phát hiện bất thường DNS!"
            };

        sw.Stop();
        report.DurationMs = sw.ElapsedMilliseconds;
        return report;
    }

    public byte[] BuildCsvBytes(DomainSecurityReport report)
    {
        var sb = new StringBuilder();
        sb.AppendLine("Section,Item,Status,Score,Detail,Recommendation");
        sb.AppendLine(string.Join(",",
            CsvCell("SUMMARY"),
            CsvCell(report.Domain),
            CsvCell($"Grade {report.Grade}"),
            CsvCell($"{report.OverallScore}/100"),
            CsvCell(report.OverallVerdict),
            CsvCell(report.AuditedAtVn)));

        foreach (var c in report.Checks)
        {
            sb.AppendLine(string.Join(",",
                CsvCell("SECURITY_CHECK"),
                CsvCell($"{c.Code} - {c.Name}"),
                CsvCell(c.Status),
                CsvCell($"{c.ScoreAwarded}/{c.MaxScore}"),
                CsvCell($"{c.Analysis} | Raw: {c.RawRecord}"),
                CsvCell(c.Recommendation)));
        }

        foreach (var r in report.ResolverComparisons)
        {
            sb.AppendLine(string.Join(",",
                CsvCell("DNS_RESOLVER"),
                CsvCell(r.Label),
                CsvCell(r.Success ? r.RCodeName : "ERROR"),
                CsvCell($"{r.LatencyMs} ms"),
                CsvCell($"A=[{string.Join("; ", r.ARecords)}] AAAA=[{string.Join("; ", r.AaaaRecords)}]"),
                CsvCell(r.ErrorMessage)));
        }

        var preamble = Encoding.UTF8.GetPreamble();
        var body = Encoding.UTF8.GetBytes(sb.ToString());
        var result = new byte[preamble.Length + body.Length];
        Buffer.BlockCopy(preamble, 0, result, 0, preamble.Length);
        Buffer.BlockCopy(body, 0, result, preamble.Length, body.Length);
        return result;
    }

    private static DomainSecurityCheckItem EvaluateSpf(DnsQueryResult txtRes, bool networkOk)
    {
        var item = new DomainSecurityCheckItem
        {
            Code = "SPF",
            Name = "Bản ghi SPF (Sender Policy Framework)",
            MaxScore = 25
        };

        if (!txtRes.Success && !networkOk)
        {
            item.Status = "Error";
            item.Analysis = "Không truy vấn được bản ghi TXT để kiểm tra SPF.";
            item.Recommendation = "Kiểm tra kết nối Internet / cổng DNS 53 rồi thử lại.";
            return item;
        }

        var spfRecords = txtRes.Values
            .Where(v => v.TrimStart().StartsWith("v=spf1", StringComparison.OrdinalIgnoreCase))
            .ToList();

        if (spfRecords.Count == 0)
        {
            item.Status = "Fail";
            item.ScoreAwarded = 0;
            item.Analysis = "Không tìm thấy bản ghi SPF (v=spf1). Bất kỳ máy chủ nào cũng có thể gửi email giả danh tên miền này.";
            item.Recommendation = "Thêm bản ghi TXT dạng: v=spf1 include:_spf.google.com -all (hoặc IP Mail Server nhà trường).";
            return item;
        }

        var raw = string.Join(" | ", spfRecords);
        item.RawRecord = raw;

        if (spfRecords.Count > 1)
        {
            item.Status = "Warn";
            item.ScoreAwarded = 10;
            item.Analysis = $"Phát hiện {spfRecords.Count} bản ghi SPF cùng tồn tại (vi phạm RFC 7208 — bộ lọc mail sẽ báo lỗi PermError).";
            item.Recommendation = "Gộp toàn bộ cơ chế gửi mail vào duy nhất 1 bản ghi TXT v=spf1.";
            return item;
        }

        var lower = spfRecords[0].ToLowerInvariant();
        if (lower.Contains("-all"))
        {
            item.Status = "Pass";
            item.ScoreAwarded = 25;
            item.Analysis = "Cấu hình SPF chặt chẽ (-all HardFail): từ chối máy chủ không được ủy quyền gửi mail giả danh.";
            item.Recommendation = "Duy trì tốt. Rà soát định kỳ để số lượng tra cứu DNS (include) không vượt quá 10.";
        }
        else if (lower.Contains("~all"))
        {
            item.Status = "Pass";
            item.ScoreAwarded = 20;
            item.Analysis = "Đã có SPF với cơ chế ~all (SoftFail): email giả danh bị đánh dấu nghi ngờ / vào thư mục Spam.";
            item.Recommendation = "Khi đã xác nhận đủ IP Mail Server hợp lệ, nên nâng từ ~all lên -all kết hợp DMARC reject.";
        }
        else if (lower.Contains("+all"))
        {
            item.Status = "Fail";
            item.ScoreAwarded = 0;
            item.Analysis = "Cấu hình nguy hiểm (+all): cho phép MỌI máy chủ trên Internet gửi email dưới tên miền này!";
            item.Recommendation = "Thay ngay +all thành ~all hoặc -all.";
        }
        else
        {
            item.Status = "Warn";
            item.ScoreAwarded = 10;
            item.Analysis = "Có bản ghi SPF nhưng cơ chế kết thúc yếu (?all hoặc thiếu all/redirect).";
            item.Recommendation = "Bổ sung hậu tố ~all hoặc -all ở cuối bản ghi SPF.";
        }

        return item;
    }

    private static DomainSecurityCheckItem EvaluateDmarc(DnsQueryResult dmarcRes, bool networkOk)
    {
        var item = new DomainSecurityCheckItem
        {
            Code = "DMARC",
            Name = "Chính sách DMARC (_dmarc)",
            MaxScore = 30
        };

        if (!dmarcRes.Success && !networkOk)
        {
            item.Status = "Error";
            item.Analysis = "Không truy vấn được bản ghi _dmarc.";
            item.Recommendation = "Kiểm tra kết nối DNS và thử lại.";
            return item;
        }

        var rec = dmarcRes.Values.FirstOrDefault(v =>
            v.TrimStart().StartsWith("v=DMARC1", StringComparison.OrdinalIgnoreCase));

        if (string.IsNullOrEmpty(rec))
        {
            item.Status = "Fail";
            item.ScoreAwarded = 0;
            item.Analysis = "Thiếu bản ghi _dmarc TXT. Tên miền dễ bị kẻ xấu giả mạo gửi email lừa đảo sinh viên/giảng viên (Phishing).";
            item.Recommendation = "Tạo bản ghi TXT tại _dmarc.<domain>: v=DMARC1; p=quarantine; rua=mailto:it-security@<domain>";
            return item;
        }

        item.RawRecord = rec;
        var lower = rec.ToLowerInvariant();
        var hasRua = lower.Contains("rua=");

        if (Regex.IsMatch(lower, @"\bp\s*=\s*reject\b"))
        {
            item.Status = "Pass";
            item.ScoreAwarded = 30;
            item.Analysis = "Chính sách DMARC ở mức cao nhất (p=reject): email giả mạo sẽ bị máy chủ nhận chặn bỏ ngay lập tức."
                + (hasRua ? " Đã cấu hình địa chỉ nhận báo cáo tổng hợp (rua)." : " Chưa thấy địa chỉ báo cáo (rua=).");
            item.Recommendation = hasRua ? "Cấu hình chuẩn bảo mật tốt." : "Nên bổ sung rua=mailto:... để nhận báo cáo định kỳ các nguồn giả mạo.";
        }
        else if (Regex.IsMatch(lower, @"\bp\s*=\s*quarantine\b"))
        {
            item.Status = "Pass";
            item.ScoreAwarded = 24;
            item.Analysis = "Chính sách DMARC tốt (p=quarantine): email không qua xác thực SPF/DKIM sẽ bị cách ly vào Spam.";
            item.Recommendation = "Sau thời gian theo dõi báo cáo rua ổn định, có thể nâng lên p=reject để chặn tuyệt đối.";
        }
        else if (Regex.IsMatch(lower, @"\bp\s*=\s*none\b"))
        {
            item.Status = "Warn";
            item.ScoreAwarded = 12;
            item.Analysis = "Đã bật DMARC nhưng mới ở chế độ giám sát (p=none): chưa thực sự chặn hay cách ly email giả mạo.";
            item.Recommendation = "Theo dõi báo cáo rua rồi chuyển dần từ p=none sang p=quarantine hoặc p=reject.";
        }
        else
        {
            item.Status = "Warn";
            item.ScoreAwarded = 10;
            item.Analysis = "Bản ghi DMARC tồn tại nhưng không xác định rõ tham số p= (policy).";
            item.Recommendation = "Đảm bảo cú pháp chuẩn: v=DMARC1; p=quarantine; ...";
        }

        return item;
    }

    private static DomainSecurityCheckItem EvaluateDkim(List<DkimSelectorResult> selectors, bool networkOk)
    {
        var item = new DomainSecurityCheckItem
        {
            Code = "DKIM",
            Name = "Chữ ký số Email DKIM (Selector phổ biến)",
            MaxScore = 15
        };

        if (!networkOk)
        {
            item.Status = "Error";
            item.Analysis = "Không thể dò các selector DKIM do lỗi kết nối DNS.";
            item.Recommendation = "Kiểm tra kết nối Internet rồi chạy lại.";
            return item;
        }

        var found = selectors.Where(s => s.Found).ToList();
        if (found.Count > 0)
        {
            item.Status = "Pass";
            item.ScoreAwarded = 15;
            item.RawRecord = string.Join(" | ", found.Select(f => $"{f.Selector}._domainkey: {f.RecordSnippet}"));
            item.Analysis = $"Tìm thấy {found.Count} khóa công khai DKIM hợp lệ (selector: {string.Join(", ", found.Select(f => f.Selector))}).";
            item.Recommendation = "Tiếp tục xoay vòng khóa DKIM định kỳ (khuyến nghị RSA 2048-bit).";
        }
        else
        {
            item.Status = "Warn";
            item.ScoreAwarded = 8;
            item.Analysis = $"Không thấy bản ghi DKIM ở {selectors.Count} selector phổ biến ({string.Join(", ", selectors.Select(s => s.Selector))}). Tên miền vẫn có thể đang dùng tên selector riêng (như s2024, edu1...).";
            item.Recommendation = "Kiểm tra trong header email thật gửi từ tên miền (trường DKIM-Signature: s=...) rồi nhập vào ô Selector tùy chọn để xác minh chính xác.";
        }

        return item;
    }

    private static DomainSecurityCheckItem EvaluateCaa(DnsQueryResult caaRes, bool networkOk)
    {
        var item = new DomainSecurityCheckItem
        {
            Code = "CAA",
            Name = "Kiểm soát Cấp Chứng chỉ SSL (DNS CAA)",
            MaxScore = 10
        };

        if (!caaRes.Success && !networkOk)
        {
            item.Status = "Error";
            item.Analysis = "Không truy vấn được bản ghi CAA (Type 257).";
            item.Recommendation = "Kiểm tra lại kết nối DNS.";
            return item;
        }

        if (caaRes.Values.Count > 0)
        {
            item.Status = "Pass";
            item.ScoreAwarded = 10;
            item.RawRecord = string.Join(" | ", caaRes.Values);
            item.Analysis = $"Đã thiết lập {caaRes.Values.Count} bản ghi CAA: chỉ cho phép các Tổ chức CA được chỉ định cấp chứng chỉ HTTPS cho tên miền.";
            item.Recommendation = "Giữ nguyên và cập nhật nếu nhà trường đổi nhà cung cấp SSL (Let's Encrypt, DigiCert, Sectigo...).";
        }
        else
        {
            item.Status = "Warn";
            item.ScoreAwarded = 4;
            item.Analysis = "Chưa có bản ghi CAA: bất kỳ CA công cộng nào trên thế giới cũng có thể cấp chứng chỉ SSL nếu xảy ra sự cố xác thực tên miền.";
            item.Recommendation = "Thêm bản ghi DNS CAA (VD: 0 issue \"letsencrypt.org\" hoặc CA mà trường đang mua) để tăng cường phòng thủ SSL.";
        }

        return item;
    }

    private static DomainSecurityCheckItem EvaluateDnsConsistency(DomainSecurityReport report)
    {
        var item = new DomainSecurityCheckItem
        {
            Code = "DNS-SYNC",
            Name = "Đối chiếu Nhất quán Đa Máy chủ DNS (Chống Poisoning)",
            MaxScore = 10
        };

        var okResolvers = report.ResolverComparisons.Where(r => r.Success).ToList();
        if (okResolvers.Count == 0)
        {
            item.Status = "Error";
            report.DnsConsistencyStatus = "Error";
            report.DnsConsistencyDetail = "Không nhận được phản hồi từ bất kỳ máy chủ DNS nào.";
            item.Analysis = report.DnsConsistencyDetail;
            item.Recommendation = "Kiểm tra kết nối Internet hoặc tường lửa cổng UDP/53.";
            return item;
        }

        var local = okResolvers.FirstOrDefault(r => r.Label.StartsWith("DNS Nội bộ", StringComparison.Ordinal));
        var publics = okResolvers.Where(r => !r.Label.StartsWith("DNS Nội bộ", StringComparison.Ordinal)).ToList();

        if (local != null && publics.Count > 0)
        {
            var localPrivateIps = local.ARecords.Where(IsPrivateOrLoopbackIp).ToList();
            var publicAllPrivate = publics.All(p => p.ARecords.All(IsPrivateOrLoopbackIp) && p.ARecords.Count > 0);

            if (localPrivateIps.Count > 0 && !publicAllPrivate)
            {
                item.Status = "Fail";
                item.ScoreAwarded = 0;
                report.DnsConsistencyStatus = "Suspicious";
                report.DnsConsistencyDetail = $"CẢNH BÁO: DNS nội bộ ({local.ServerIp}) trả về IP nội bộ/vòng lặp ({string.Join(", ", localPrivateIps)}) trong khi DNS công cộng trả IP Public! Nghi vấn DNS Redirect / Captive Portal / DNS Spoofing (hoặc Split-Horizon DNS nội bộ).";
                item.RawRecord = report.DnsConsistencyDetail;
                item.Analysis = report.DnsConsistencyDetail;
                item.Recommendation = "Xác minh xem tên miền có được cấu hình Split-DNS nội bộ hợp lệ hay không; nếu không, kiểm tra ngay Router/DNS nội bộ.";
                return item;
            }

            var publicIps = publics.SelectMany(p => p.ARecords).ToHashSet(StringComparer.OrdinalIgnoreCase);
            var overlap = local.ARecords.Any(ip => publicIps.Contains(ip));
            var samePrefix24 = local.ARecords.Any(lip =>
                publicIps.Any(pip => SameSlash16Prefix(lip, pip)));

            if (overlap || (local.ARecords.Count == 0 && publicIps.Count == 0))
            {
                item.Status = "Pass";
                item.ScoreAwarded = 10;
                report.DnsConsistencyStatus = "Consistent";
                report.DnsConsistencyDetail = $"Khớp hoàn toàn giữa DNS nội bộ ({local.ServerIp}) với Google 8.8.8.8 / Cloudflare 1.1.1.1.";
            }
            else if (samePrefix24)
            {
                item.Status = "Pass";
                item.ScoreAwarded = 9;
                report.DnsConsistencyStatus = "GeoCDN";
                report.DnsConsistencyDetail = "IP khác nhau trong cùng dải CDN/Anycast (bình thường với các tên miền dùng Cloudflare/Google/Akamai CDN).";
            }
            else
            {
                item.Status = "Warn";
                item.ScoreAwarded = 5;
                report.DnsConsistencyStatus = "Divergent";
                report.DnsConsistencyDetail = $"DNS nội bộ trả về [{string.Join(", ", local.ARecords)}] khác dải mạng so với DNS công cộng [{string.Join(", ", publicIps.Take(4))}]. Có thể do CDN theo vùng hoặc DNS nội bộ đang điều hướng riêng.";
            }
        }
        else
        {
            item.Status = "Pass";
            item.ScoreAwarded = 10;
            report.DnsConsistencyStatus = "PublicOnly";
            report.DnsConsistencyDetail = $"Đã đối chiếu thành công qua {okResolvers.Count} máy chủ DNS công cộng (8.8.8.8 & 1.1.1.1).";
        }

        item.Analysis = report.DnsConsistencyDetail;
        item.Recommendation = item.Status == "Pass"
            ? "Không phát hiện dấu hiệu giả mạo bản ghi A."
            : "Kiểm tra bảng phân giải DNS trên Router/Gateway và thử so sánh với DoH/DoT.";
        return item;
    }

    private static DomainSecurityCheckItem EvaluateNxDomainHijack(
        DomainSecurityReport report,
        DnsQueryResult nxLocal,
        DnsQueryResult nxGoogle,
        string? localDns)
    {
        var item = new DomainSecurityCheckItem
        {
            Code = "NXDOMAIN",
            Name = "Kiểm tra Chặn/Lái hướng Tên miền không tồn tại (DNS Hijacking)",
            MaxScore = 10
        };

        if (!nxLocal.Success && !nxGoogle.Success)
        {
            item.Status = "Error";
            report.NxDomainDetail = "Không truy vấn được bài kiểm tra NXDOMAIN.";
            item.Analysis = report.NxDomainDetail;
            item.Recommendation = "Kiểm tra kết nối DNS rồi thử lại.";
            return item;
        }

        var localReturnedIp = nxLocal.Success && nxLocal.RCode == 0 && nxLocal.ARecordsCount() > 0;
        var googleReturnedIp = nxGoogle.Success && nxGoogle.RCode == 0 && nxGoogle.ARecordsCount() > 0;

        if (localReturnedIp && !googleReturnedIp)
        {
            report.NxDomainHijackDetected = true;
            item.Status = "Fail";
            item.ScoreAwarded = 0;
            report.NxDomainDetail = $"PHÁT HIỆN DNS HIJACKING: DNS nội bộ ({localDns}) trả IP [{string.Join(", ", nxLocal.Values)}] cho tên miền không tồn tại '{report.NxDomainCheckHost}', trong khi Google DNS trả đúng {nxGoogle.RCodeName}!";
            item.RawRecord = string.Join(", ", nxLocal.Values);
            item.Analysis = report.NxDomainDetail;
            item.Recommendation = "Mạng hiện tại có thể đang bị ISP/Router lái hướng NXDOMAIN (quảng cáo/Captive Portal/MITM). Nên cấu hình DNS sạch (1.1.1.1 / 8.8.8.8) hoặc bật DNS-over-HTTPS.";
        }
        else if (googleReturnedIp)
        {
            report.NxDomainHijackDetected = false;
            item.Status = "Warn";
            item.ScoreAwarded = 7;
            report.NxDomainDetail = $"Tên miền gốc đang bật Wildcard DNS (*.{report.Domain} → {string.Join(", ", nxGoogle.Values.Take(2))}) ở cả máy chủ công cộng — đây là cấu hình chủ động của chủ tên miền, không phải hijack cục bộ.";
            item.Analysis = report.NxDomainDetail;
            item.Recommendation = "Lưu ý Wildcard DNS có thể che giấu lỗi gõ nhầm subdomain; chỉ nên dùng khi thực sự cần.";
        }
        else
        {
            report.NxDomainHijackDetected = false;
            item.Status = "Pass";
            item.ScoreAwarded = 10;
            report.NxDomainDetail = $"An toàn: cả DNS nội bộ và DNS công cộng đều trả về chuẩn NXDOMAIN cho '{report.NxDomainCheckHost}' (không bị lái hướng).";
            item.Analysis = report.NxDomainDetail;
            item.Recommendation = "Hạ tầng phân giải DNS sạch, không bị can thiệp NXDOMAIN.";
        }

        return item;
    }

    private async Task<DnsQueryResult> QueryWithFallbackAsync(
        string domain,
        ushort qType,
        string primaryServer,
        string fallbackServer,
        CancellationToken ct)
    {
        var primary = await QueryDnsAsync(primaryServer, domain, qType, ct);
        if (primary.Success || string.Equals(primaryServer, fallbackServer, StringComparison.OrdinalIgnoreCase))
        {
            return primary;
        }

        return await QueryDnsAsync(fallbackServer, domain, qType, ct);
    }

    public static async Task<DnsQueryResult> QueryDnsAsync(
        string dnsServerIp,
        string domain,
        ushort qType,
        CancellationToken ct = default)
    {
        if (!IPAddress.TryParse(dnsServerIp, out var serverAddr))
        {
            return new DnsQueryResult(false, -1, "INVALID_IP", 0, new List<string>(), "IP DNS không hợp lệ");
        }

        var txId = (ushort)RandomNumberGenerator.GetInt32(1, 65535);
        var queryPacket = BuildDnsQueryPacket(txId, domain, qType);
        var sw = Stopwatch.StartNew();

        try
        {
            byte[] responseBytes;
            using (var udp = new UdpClient(serverAddr.AddressFamily))
            {
                using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                timeoutCts.CancelAfter(TimeSpan.FromMilliseconds(3500));

                await udp.SendAsync(queryPacket, queryPacket.Length, new IPEndPoint(serverAddr, 53));
                var recv = await udp.ReceiveAsync(timeoutCts.Token);
                responseBytes = recv.Buffer;
            }

            // If truncated (TC bit = 0x0200), retry over TCP:53
            if (responseBytes.Length >= 12)
            {
                var flags = BinaryPrimitives.ReadUInt16BigEndian(responseBytes.AsSpan(2, 2));
                if ((flags & 0x0200) != 0)
                {
                    var tcpResp = await QueryDnsOverTcpAsync(serverAddr, queryPacket, ct);
                    if (tcpResp != null && tcpResp.Length >= 12)
                    {
                        responseBytes = tcpResp;
                    }
                }
            }

            sw.Stop();
            return ParseDnsResponse(responseBytes, txId, qType, Math.Round(sw.Elapsed.TotalMilliseconds, 1));
        }
        catch (Exception ex)
        {
            sw.Stop();
            return new DnsQueryResult(false, -1, "TIMEOUT", Math.Round(sw.Elapsed.TotalMilliseconds, 1), new List<string>(), ex.Message);
        }
    }

    private static async Task<byte[]?> QueryDnsOverTcpAsync(IPAddress serverAddr, byte[] queryPacket, CancellationToken ct)
    {
        try
        {
            using var tcp = new TcpClient(serverAddr.AddressFamily);
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(TimeSpan.FromMilliseconds(3500));

            await tcp.ConnectAsync(serverAddr, 53, timeoutCts.Token);
            await using var stream = tcp.GetStream();

            var lenBuf = new byte[2];
            BinaryPrimitives.WriteUInt16BigEndian(lenBuf, (ushort)queryPacket.Length);
            await stream.WriteAsync(lenBuf, timeoutCts.Token);
            await stream.WriteAsync(queryPacket, timeoutCts.Token);
            await stream.FlushAsync(timeoutCts.Token);

            var respLenBuf = new byte[2];
            if (!await ReadExactAsync(stream, respLenBuf, timeoutCts.Token))
            {
                return null;
            }

            var respLen = BinaryPrimitives.ReadUInt16BigEndian(respLenBuf);
            if (respLen < 12 || respLen > 65535)
            {
                return null;
            }

            var resp = new byte[respLen];
            return await ReadExactAsync(stream, resp, timeoutCts.Token) ? resp : null;
        }
        catch
        {
            return null;
        }
    }

    private static async Task<bool> ReadExactAsync(Stream stream, byte[] buffer, CancellationToken ct)
    {
        var offset = 0;
        while (offset < buffer.Length)
        {
            var read = await stream.ReadAsync(buffer.AsMemory(offset, buffer.Length - offset), ct);
            if (read <= 0) return false;
            offset += read;
        }
        return true;
    }

    private static byte[] BuildDnsQueryPacket(ushort txId, string domain, ushort qType)
    {
        using var ms = new MemoryStream();
        var hdr = new byte[12];
        BinaryPrimitives.WriteUInt16BigEndian(hdr.AsSpan(0, 2), txId);
        BinaryPrimitives.WriteUInt16BigEndian(hdr.AsSpan(2, 2), 0x0100); // Standard query, RD=1
        BinaryPrimitives.WriteUInt16BigEndian(hdr.AsSpan(4, 2), 1);      // QDCOUNT = 1
        BinaryPrimitives.WriteUInt16BigEndian(hdr.AsSpan(6, 2), 0);      // ANCOUNT = 0
        BinaryPrimitives.WriteUInt16BigEndian(hdr.AsSpan(8, 2), 0);      // NSCOUNT = 0
        BinaryPrimitives.WriteUInt16BigEndian(hdr.AsSpan(10, 2), 1);     // ARCOUNT = 1 (EDNS0 OPT)
        ms.Write(hdr);

        foreach (var label in domain.Trim('.').Split('.', StringSplitOptions.RemoveEmptyEntries))
        {
            var labelBytes = Encoding.ASCII.GetBytes(label);
            ms.WriteByte((byte)Math.Min(63, labelBytes.Length));
            ms.Write(labelBytes, 0, Math.Min(63, labelBytes.Length));
        }
        ms.WriteByte(0);

        var qTail = new byte[4];
        BinaryPrimitives.WriteUInt16BigEndian(qTail.AsSpan(0, 2), qType);
        BinaryPrimitives.WriteUInt16BigEndian(qTail.AsSpan(2, 2), 1); // IN
        ms.Write(qTail);

        // EDNS0 OPT pseudo-RR (RFC 6891) requesting 4096-byte UDP payload
        var opt = new byte[11];
        opt[0] = 0;                                                  // Root name
        BinaryPrimitives.WriteUInt16BigEndian(opt.AsSpan(1, 2), 41); // Type OPT
        BinaryPrimitives.WriteUInt16BigEndian(opt.AsSpan(3, 2), 4096); // UDP payload size
        // bytes 5..10 remain 0 (ext RCODE, EDNS version 0, flags 0, RDLEN 0)
        ms.Write(opt);

        return ms.ToArray();
    }

    private static DnsQueryResult ParseDnsResponse(byte[] data, ushort expectedTxId, ushort wantedType, double latencyMs)
    {
        if (data.Length < 12)
        {
            return new DnsQueryResult(false, -1, "MALFORMED", latencyMs, new List<string>(), "Gói phản hồi DNS quá ngắn.");
        }

        var rxId = BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(0, 2));
        if (rxId != expectedTxId)
        {
            return new DnsQueryResult(false, -1, "TXID_MISMATCH", latencyMs, new List<string>(), "Transaction ID không khớp.");
        }

        var flags = BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(2, 2));
        var rcode = flags & 0x000F;
        var rcodeName = rcode switch
        {
            0 => "NOERROR",
            1 => "FORMERR",
            2 => "SERVFAIL",
            3 => "NXDOMAIN",
            4 => "NOTIMP",
            5 => "REFUSED",
            _ => $"RCODE_{rcode}"
        };

        var qdCount = BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(4, 2));
        var anCount = BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(6, 2));

        var offset = 12;
        for (var q = 0; q < qdCount && offset < data.Length; q++)
        {
            if (!SkipDnsName(data, ref offset) || offset + 4 > data.Length)
            {
                break;
            }
            offset += 4;
        }

        var values = new List<string>();
        for (var a = 0; a < anCount && offset + 10 <= data.Length; a++)
        {
            if (!SkipDnsName(data, ref offset) || offset + 10 > data.Length)
            {
                break;
            }

            var rrType = BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(offset, 2));
            // class: offset + 2, ttl: offset + 4
            var rdLen = BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(offset + 8, 2));
            offset += 10;

            if (offset + rdLen > data.Length)
            {
                break;
            }

            var rdStart = offset;
            var rdEnd = offset + rdLen;

            if (rrType == wantedType)
            {
                var decoded = DecodeRData(data, rrType, rdStart, rdEnd);
                if (!string.IsNullOrWhiteSpace(decoded))
                {
                    values.Add(decoded);
                }
            }

            offset = rdEnd;
        }

        return new DnsQueryResult(true, rcode, rcodeName, latencyMs, values, string.Empty);
    }

    private static string DecodeRData(byte[] packet, ushort rrType, int rdStart, int rdEnd)
    {
        var len = rdEnd - rdStart;
        switch (rrType)
        {
            case TypeA when len == 4:
                return new IPAddress(packet.AsSpan(rdStart, 4)).ToString();

            case TypeAaaa when len == 16:
                return new IPAddress(packet.AsSpan(rdStart, 16)).ToString();

            case TypeNs:
                {
                    var pos = rdStart;
                    return ReadDnsName(packet, ref pos);
                }

            case TypeMx when len >= 3:
                {
                    var pref = BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(rdStart, 2));
                    var pos = rdStart + 2;
                    var exchange = ReadDnsName(packet, ref pos);
                    return $"[{pref}] {exchange}";
                }

            case TypeTxt:
                {
                    var sb = new StringBuilder();
                    var pos = rdStart;
                    while (pos < rdEnd)
                    {
                        var segLen = packet[pos++];
                        if (pos + segLen > rdEnd) break;
                        sb.Append(Encoding.UTF8.GetString(packet, pos, segLen));
                        pos += segLen;
                    }
                    return sb.ToString();
                }

            case TypeSoa:
                {
                    var pos = rdStart;
                    var mname = ReadDnsName(packet, ref pos);
                    var rname = ReadDnsName(packet, ref pos);
                    if (pos + 20 <= rdEnd)
                    {
                        var serial = BinaryPrimitives.ReadUInt32BigEndian(packet.AsSpan(pos, 4));
                        return $"Primary NS: {mname} | Admin: {rname} | Serial: {serial}";
                    }
                    return $"Primary NS: {mname}";
                }

            case TypeCaa when len >= 2:
                {
                    var flags = packet[rdStart];
                    var tagLen = packet[rdStart + 1];
                    if (rdStart + 2 + tagLen <= rdEnd)
                    {
                        var tag = Encoding.ASCII.GetString(packet, rdStart + 2, tagLen);
                        var val = Encoding.UTF8.GetString(packet, rdStart + 2 + tagLen, rdEnd - (rdStart + 2 + tagLen));
                        return $"{flags} {tag} \"{val}\"";
                    }
                    return string.Empty;
                }

            default:
                return string.Empty;
        }
    }

    private static bool SkipDnsName(byte[] packet, ref int offset)
    {
        var safety = 0;
        while (offset < packet.Length && safety++ < 128)
        {
            var len = packet[offset];
            if (len == 0)
            {
                offset++;
                return true;
            }
            if ((len & 0xC0) == 0xC0)
            {
                if (offset + 1 >= packet.Length) return false;
                offset += 2;
                return true;
            }
            offset += 1 + len;
        }
        return false;
    }

    private static string ReadDnsName(byte[] packet, ref int offset)
    {
        var labels = new List<string>();
        var pos = offset;
        var jumped = false;
        var jumps = 0;

        while (pos < packet.Length && jumps < 16)
        {
            var len = packet[pos];
            if (len == 0)
            {
                if (!jumped) offset = pos + 1;
                break;
            }

            if ((len & 0xC0) == 0xC0)
            {
                if (pos + 1 >= packet.Length) break;
                var ptr = ((len & 0x3F) << 8) | packet[pos + 1];
                if (!jumped)
                {
                    offset = pos + 2;
                    jumped = true;
                }
                pos = ptr;
                jumps++;
                continue;
            }

            pos++;
            if (pos + len > packet.Length) break;
            labels.Add(Encoding.ASCII.GetString(packet, pos, len));
            pos += len;
            if (!jumped) offset = pos;
        }

        return string.Join('.', labels);
    }

    private static string NormalizeDomain(string raw)
    {
        var s = (raw ?? string.Empty).Trim().ToLowerInvariant();
        if (s.StartsWith("http://", StringComparison.OrdinalIgnoreCase)) s = s[7..];
        if (s.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) s = s[8..];
        var slash = s.IndexOf('/');
        if (slash >= 0) s = s[..slash];
        var colon = s.IndexOf(':');
        if (colon >= 0) s = s[..colon];
        if (s.StartsWith("www.", StringComparison.OrdinalIgnoreCase) && s.Count(c => c == '.') >= 2)
        {
            s = s[4..];
        }
        return s.Trim('.');
    }

    private static bool IsPrivateOrLoopbackIp(string ipText)
    {
        if (!IPAddress.TryParse(ipText, out var addr) || addr.AddressFamily != AddressFamily.InterNetwork)
        {
            return false;
        }

        var b = addr.GetAddressBytes();
        return b[0] == 10
               || b[0] == 127
               || b[0] == 0
               || (b[0] == 172 && b[1] >= 16 && b[1] <= 31)
               || (b[0] == 192 && b[1] == 168)
               || (b[0] == 169 && b[1] == 254);
    }

    private static bool SameSlash16Prefix(string ip1, string ip2)
    {
        if (!IPAddress.TryParse(ip1, out var a1) || !IPAddress.TryParse(ip2, out var a2)) return false;
        if (a1.AddressFamily != AddressFamily.InterNetwork || a2.AddressFamily != AddressFamily.InterNetwork) return false;
        var b1 = a1.GetAddressBytes();
        var b2 = a2.GetAddressBytes();
        return b1[0] == b2[0] && b1[1] == b2[1];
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

    public static string SerializeReport(DomainSecurityReport report) => JsonSerializer.Serialize(report);

    public static DomainSecurityReport? DeserializeReport(string json)
    {
        if (string.IsNullOrWhiteSpace(json)) return null;
        try { return JsonSerializer.Deserialize<DomainSecurityReport>(json); }
        catch { return null; }
    }
}

internal static class DnsQueryResultExtensions
{
    public static int ARecordsCount(this DomainSecurityService.DnsQueryResult res) => res.Values.Count;
}
