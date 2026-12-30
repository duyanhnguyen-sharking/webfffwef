using System.Net;
using System.Security.Claims;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using SchoolNetMonitor.Web.Services;

namespace SchoolNetMonitor.Web.Controllers;

[AllowAnonymous]
public class AuthController : Controller
{
    private readonly SocAuthService _authService;
    private readonly IAntiforgery _antiforgery;
    private readonly ILogger<AuthController> _logger;

    public AuthController(SocAuthService authService, IAntiforgery antiforgery, ILogger<AuthController> logger)
    {
        _authService = authService;
        _antiforgery = antiforgery;
        _logger = logger;
    }

    /// <summary>
    /// Trang đăng nhập HTML thuần độc lập (không nạp blazor.web.js trước khi có Cookie)
    /// để sau khi đăng nhập trình duyệt mở kết nối WebSocket SignalR /_blazor mới 100% có hiệu lực tương tác.
    /// </summary>
    [HttpGet("/Login")]
    [HttpGet("/AccessDenied")]
    public IActionResult LoginPage(
        [FromQuery] string? returnUrl = "/",
        [FromQuery] string? ReturnUrl = null,
        [FromQuery] int error = 0,
        [FromQuery] int retry = 0,
        [FromQuery] int rem = -1)
    {
        Response.Headers.CacheControl = "no-store, no-cache, must-revalidate";
        Response.Headers.Pragma = "no-cache";

        var isAccessDenied = HttpContext.Request.Path.StartsWithSegments("/AccessDenied", StringComparison.OrdinalIgnoreCase);
        var safeReturn = NormalizeReturnUrl(!string.IsNullOrWhiteSpace(ReturnUrl) ? ReturnUrl : returnUrl);

        if (!isAccessDenied && error == 0 && HttpContext.User.Identity?.IsAuthenticated == true)
        {
            return LocalRedirect(safeReturn);
        }

        var clientIp = GetClientIp();
        var (allowed, activeRetrySeconds, _) = _authService.CheckLoginAllowed(clientIp);
        if (!allowed)
        {
            error = 2;
            retry = activeRetrySeconds;
        }

        var afTokens = _antiforgery.GetAndStoreTokens(HttpContext);

        var bannerHtml = isAccessDenied
            ? "<div class='banner warn'><strong>Không đủ quyền hạn:</strong> Tài khoản Giám sát viên (Viewer) chỉ có quyền Xem. Vui lòng đăng nhập tài khoản <strong>admin</strong> để thay đổi cấu hình quản trị.</div>"
            : error == 2
                ? $"<div class='banner err'><strong>Tạm khóa chống Brute-Force:</strong> IP của bạn đã nhập sai quá {SocAuthService.MaxFailedLoginAttempts} lần liên tiếp. Vui lòng thử lại sau <strong>{FormatRetryDuration(Math.Max(retry, 1))}</strong>.</div>"
                : error == 3
                    ? "<div class='banner warn'>Phiên biểu mẫu bảo mật (CSRF) đã được làm mới. Vui lòng nhập lại mật khẩu để tiếp tục.</div>"
                    : error == 1
                        ? $"<div class='banner err'>Sai tên đăng nhập hoặc mật khẩu.{(rem > 0 ? $" Còn <strong>{rem}</strong> lần thử trước khi tạm khóa 5 phút." : string.Empty)}</div>"
                        : string.Empty;

        var disabledAttr = !allowed ? "disabled" : string.Empty;

        var html = $$"""
            <!DOCTYPE html>
            <html lang="vi">
            <head>
                <meta charset="utf-8" />
                <meta name="viewport" content="width=device-width, initial-scale=1.0" />
                <title>Đăng nhập SOC — SchoolNetMonitor</title>
                <link rel="icon" type="image/svg+xml" href="/favicon.svg" />
                <style>
                    * { box-sizing: border-box; font-family: "Plus Jakarta Sans", "Inter", "Segoe UI", system-ui, -apple-system, sans-serif; }
                    body {
                        margin: 0; min-height: 100vh; display: flex; flex-direction: column; justify-content: space-between;
                        padding: 24px 28px; color: #f4f4f5; background-color: #09090b;
                        background-image: radial-gradient(ellipse 680px 300px at 50% 0%, rgba(52,211,153,0.13), transparent 72%);
                        -webkit-font-smoothing: antialiased;
                    }
                    .topbar {
                        width: 100%; max-width: 1080px; margin: 0 auto;
                        display: flex; align-items: center; justify-content: space-between; gap: 12px;
                    }
                    .brand { display: inline-flex; align-items: center; gap: 10px; text-decoration: none; color: #ffffff; }
                    .brand-name { font-size: 15px; font-weight: 700; letter-spacing: -0.015em; }
                    .ver-pill {
                        font-size: 11.5px; font-weight: 600; color: #a1a1aa; padding: 4px 11px;
                        border-radius: 999px; background: #18181b; border: 1px solid #27272a;
                    }
                    .stage {
                        width: 100%; max-width: 380px; margin: auto; padding: 28px 0;
                    }
                    .head { text-align: center; margin-bottom: 24px; }
                    .head-logo { display: inline-flex; margin-bottom: 14px; filter: drop-shadow(0 8px 22px rgba(16,185,129,0.18)); }
                    .title { font-size: 24px; font-weight: 700; color: #ffffff; letter-spacing: -0.025em; margin: 0; }
                    .sub { font-size: 13px; color: #a1a1aa; margin-top: 6px; line-height: 1.5; }
                    .banner {
                        padding: 11px 13px; border-radius: 10px; font-size: 12.5px; line-height: 1.55; margin-bottom: 16px;
                    }
                    .banner.err { background: rgba(244,63,94,0.12); border: 1px solid rgba(244,63,94,0.38); color: #fecdd3; }
                    .banner.warn { background: rgba(249,115,22,0.12); border: 1px solid rgba(249,115,22,0.38); color: #fed7aa; }
                    .field { margin-bottom: 14px; }
                    label.lbl { display: block; font-size: 12.5px; font-weight: 500; color: #d4d4d8; margin-bottom: 6px; }
                    input.inp {
                        width: 100%; padding: 10px 13px; border-radius: 9px; border: 1px solid #27272a;
                        background: rgba(24,24,27,0.92); color: #ffffff; font-size: 13.5px; outline: none;
                        transition: border-color 0.15s ease, box-shadow 0.15s ease;
                    }
                    input.inp::placeholder { color: #71717a; }
                    input.inp:focus { border-color: #34d399; box-shadow: 0 0 0 3px rgba(52,211,153,0.16); }
                    input.inp:disabled { opacity: 0.5; cursor: not-allowed; }
                    .row {
                        display: flex; align-items: center; justify-content: space-between; gap: 8px;
                        margin: 4px 0 18px; font-size: 12.5px; color: #a1a1aa;
                    }
                    .chk { display: inline-flex; align-items: center; gap: 7px; cursor: pointer; user-select: none; }
                    .chk input { accent-color: #34d399; width: 14px; height: 14px; cursor: pointer; }
                    .role-tag { color: #34d399; font-weight: 600; font-size: 12px; }
                    button.submit {
                        width: 100%; padding: 11px 16px; border-radius: 9px; border: 1px solid #ffffff;
                        background: #ffffff; color: #09090b; font-weight: 600; font-size: 13.5px; cursor: pointer;
                        transition: background-color 0.15s ease, transform 0.08s ease;
                    }
                    button.submit:hover { background: #e4e4e7; border-color: #e4e4e7; }
                    button.submit:active { transform: translateY(1px); }
                    button.submit:disabled { opacity: 0.45; cursor: not-allowed; transform: none; }
                    .footer {
                        text-align: center; font-size: 12px; color: #71717a; line-height: 1.6;
                    }
                    .footer strong { color: #a1a1aa; font-weight: 600; }
                </style>
            </head>
            <body>
                <header class="topbar">
                    <a class="brand" href="/Login">
                        <svg width="32" height="32" viewBox="0 0 64 64" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
                            <defs>
                                <linearGradient id="gSNTop" x1="8" y1="8" x2="56" y2="56" gradientUnits="userSpaceOnUse">
                                    <stop stop-color="#34d399"/>
                                    <stop offset="1" stop-color="#059669"/>
                                </linearGradient>
                            </defs>
                            <rect x="4" y="4" width="56" height="56" rx="15" fill="#090d16" stroke="url(#gSNTop)" stroke-width="3"/>
                            <path d="M29 21H18.5C16.3 21 14.5 22.8 14.5 25C14.5 27.2 16.3 29 18.5 29H25.5C27.7 29 29.5 30.8 29.5 33V39C29.5 41.2 27.7 43 25.5 43H14.5" stroke="#f8fafc" stroke-width="4" stroke-linecap="round" stroke-linejoin="round"/>
                            <path d="M36.5 43V21L49.5 43V21" stroke="#34d399" stroke-width="4" stroke-linecap="round" stroke-linejoin="round"/>
                        </svg>
                        <span class="brand-name">SchoolNetMonitor</span>
                    </a>
                    <span class="ver-pill">v3.0 SOC</span>
                </header>

                <main class="stage">
                    <div class="head">
                        <div class="head-logo">
                            <svg width="52" height="52" viewBox="0 0 64 64" fill="none" xmlns="http://www.w3.org/2000/svg" aria-label="SchoolNetMonitor Logo">
                                <defs>
                                    <linearGradient id="gSNHero" x1="8" y1="8" x2="56" y2="56" gradientUnits="userSpaceOnUse">
                                        <stop stop-color="#34d399"/>
                                        <stop offset="1" stop-color="#059669"/>
                                    </linearGradient>
                                </defs>
                                <rect x="4" y="4" width="56" height="56" rx="15" fill="#090d16" stroke="url(#gSNHero)" stroke-width="2.8"/>
                                <path d="M29 21H18.5C16.3 21 14.5 22.8 14.5 25C14.5 27.2 16.3 29 18.5 29H25.5C27.7 29 29.5 30.8 29.5 33V39C29.5 41.2 27.7 43 25.5 43H14.5" stroke="#f8fafc" stroke-width="3.8" stroke-linecap="round" stroke-linejoin="round"/>
                                <path d="M36.5 43V21L49.5 43V21" stroke="#34d399" stroke-width="3.8" stroke-linecap="round" stroke-linejoin="round"/>
                            </svg>
                        </div>
                        <h1 class="title">Đăng nhập SOC</h1>
                        <div class="sub">Trung tâm vận hành &amp; giám sát hạ tầng mạng trường học</div>
                    </div>

                    {{bannerHtml}}

                    <form method="post" action="/auth/login">
                        <input type="hidden" name="{{WebUtility.HtmlEncode(afTokens.FormFieldName)}}" value="{{WebUtility.HtmlEncode(afTokens.RequestToken ?? string.Empty)}}" />
                        <input type="hidden" name="returnUrl" value="{{WebUtility.HtmlEncode(safeReturn)}}" />
                        <div class="field">
                            <label class="lbl" for="u">Tên đăng nhập</label>
                            <input class="inp" id="u" type="text" name="username" required maxlength="64" autocomplete="username" placeholder="Nhập tài khoản..." {{disabledAttr}} />
                        </div>
                        <div class="field">
                            <label class="lbl" for="p">Mật khẩu</label>
                            <input class="inp" id="p" type="password" name="password" required maxlength="128" autocomplete="current-password" placeholder="Nhập mật khẩu..." {{disabledAttr}} />
                        </div>
                        <div class="row">
                            <label class="chk">
                                <input type="checkbox" name="rememberMe" value="true" checked {{disabledAttr}} />
                                <span>Duy trì phiên trực</span>
                            </label>
                            <span class="role-tag">RBAC 2 Vai trò</span>
                        </div>
                        <button class="submit" type="submit" {{disabledAttr}}>Tiếp tục vào bảng điều khiển &rarr;</button>
                    </form>
                </main>

                <footer class="footer">
                    🔒 Bảo vệ PBKDF2-SHA256 &bull; Anti-CSRF &bull; Anti-BruteForce (khóa 5 phút sau <strong>{{SocAuthService.MaxFailedLoginAttempts}}</strong> lần sai) &bull; OWASP Headers
                </footer>
            </body>
            </html>
            """;

        return Content(html, "text/html; charset=utf-8");
    }

    [HttpPost("/auth/login")]
    [IgnoreAntiforgeryToken]
    public async Task<IActionResult> Login(
        [FromForm] string? username,
        [FromForm] string? password,
        [FromForm] bool rememberMe = true,
        [FromForm] string? returnUrl = "/")
    {
        var safeRet = NormalizeReturnUrl(returnUrl);
        var clientIp = GetClientIp();

        try
        {
            await _antiforgery.ValidateRequestAsync(HttpContext);
        }
        catch (AntiforgeryValidationException)
        {
            if (HttpContext.User.Identity?.IsAuthenticated == true)
            {
                return LocalRedirect(safeRet);
            }

            _logger.LogWarning("SOC Auth: Rejected login POST with missing/expired CSRF token from IP {ClientIp}.", clientIp);
            return Redirect($"/Login?error=3&returnUrl={Uri.EscapeDataString(safeRet)}");
        }

        var (allowed, activeRetrySeconds, _) = _authService.CheckLoginAllowed(clientIp);
        if (!allowed)
        {
            _logger.LogWarning("SOC Auth: Blocked login attempt from locked IP {ClientIp} (retry in {RetrySeconds}s).", clientIp, activeRetrySeconds);
            return Redirect($"/Login?error=2&retry={activeRetrySeconds}&returnUrl={Uri.EscapeDataString(safeRet)}");
        }

        var account = _authService.ValidateCredentials(username, password);
        if (account == null)
        {
            var (isNowLocked, retrySeconds, remaining) = _authService.RecordLoginFailure(clientIp);
            _logger.LogWarning(
                "SOC Auth: Failed login for user '{Username}' from IP {ClientIp}. Locked={IsLocked}, Remaining={Remaining}.",
                (username ?? string.Empty).Trim(),
                clientIp,
                isNowLocked,
                remaining);

            if (isNowLocked)
            {
                return Redirect($"/Login?error=2&retry={retrySeconds}&returnUrl={Uri.EscapeDataString(safeRet)}");
            }

            return Redirect($"/Login?error=1&rem={remaining}&returnUrl={Uri.EscapeDataString(safeRet)}");
        }

        _authService.RecordLoginSuccess(clientIp);
        _logger.LogInformation("SOC Auth: Successful login for user '{Username}' ({Role}) from IP {ClientIp}.", account.Username, account.Role, clientIp);

        var claims = new List<Claim>
        {
            new(ClaimTypes.Name, account.Username),
            new("DisplayName", account.DisplayName),
            new(ClaimTypes.Role, account.Role)
        };

        var identity = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
        var principal = new ClaimsPrincipal(identity);

        var expireDays = account.Role == "Viewer" ? 30 : (rememberMe ? 7 : 1);
        await HttpContext.SignInAsync(
            CookieAuthenticationDefaults.AuthenticationScheme,
            principal,
            new AuthenticationProperties
            {
                IsPersistent = rememberMe || account.Role == "Viewer",
                ExpiresUtc = DateTimeOffset.UtcNow.AddDays(expireDays),
                AllowRefresh = true
            });

        return LocalRedirect(NormalizeReturnUrl(returnUrl));
    }

    [HttpGet("/auth/logout")]
    public async Task<IActionResult> Logout()
    {
        await HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
        return Redirect("/Login");
    }

    private static string NormalizeReturnUrl(string? returnUrl)
    {
        if (string.IsNullOrWhiteSpace(returnUrl)
            || !returnUrl.StartsWith('/')
            || returnUrl.StartsWith("//")
            || returnUrl.StartsWith("/Login", StringComparison.OrdinalIgnoreCase)
            || returnUrl.StartsWith("/AccessDenied", StringComparison.OrdinalIgnoreCase))
        {
            return "/";
        }

        return returnUrl;
    }

    private string GetClientIp()
    {
        var remote = HttpContext.Connection.RemoteIpAddress;
        if (remote == null)
        {
            return "unknown";
        }

        return remote.IsIPv4MappedToIPv6 ? remote.MapToIPv4().ToString() : remote.ToString();
    }

    private static string FormatRetryDuration(int totalSeconds)
    {
        var mins = totalSeconds / 60;
        var secs = totalSeconds % 60;
        if (mins <= 0)
        {
            return $"{secs} giây";
        }

        return secs > 0 ? $"{mins} phút {secs} giây" : $"{mins} phút";
    }
}
