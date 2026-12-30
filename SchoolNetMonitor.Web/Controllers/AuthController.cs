using System.Net;
using System.Security.Claims;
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
    private readonly ILogger<AuthController> _logger;

    public AuthController(SocAuthService authService, ILogger<AuthController> logger)
    {
        _authService = authService;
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

        var bannerHtml = isAccessDenied
            ? "<div class='banner warn'><strong>Không đủ quyền hạn:</strong> Tài khoản Giám sát viên (Viewer) chỉ có quyền Xem. Vui lòng đăng nhập tài khoản <strong>admin</strong> để thay đổi cấu hình quản trị.</div>"
            : error == 2
                ? $"<div class='banner err'><strong>Tạm khóa chống Brute-Force:</strong> IP của bạn đã nhập sai quá {SocAuthService.MaxFailedLoginAttempts} lần liên tiếp. Vui lòng thử lại sau <strong>{FormatRetryDuration(Math.Max(retry, 1))}</strong>.</div>"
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
                <style>
                    * { box-sizing: border-box; font-family: "Plus Jakarta Sans", "Segoe UI", system-ui, sans-serif; }
                    body {
                        margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 20px;
                        background:
                            radial-gradient(ellipse 720px 420px at 18% 12%, rgba(20,184,166,0.15), transparent 70%),
                            radial-gradient(ellipse 760px 440px at 84% 88%, rgba(139,92,246,0.18), transparent 70%),
                            #080a16;
                        color: #e8edf7;
                    }
                    .card {
                        width: 100%; max-width: 440px; padding: 28px 26px; border-radius: 18px;
                        background: linear-gradient(180deg, rgba(20,25,48,0.96) 0%, rgba(13,17,34,0.98) 100%);
                        border: 1px solid rgba(45,212,191,0.30);
                        box-shadow: 0 22px 48px rgba(0,0,0,0.68);
                    }
                    .brand { display: flex; align-items: center; gap: 12px; margin-bottom: 18px; }
                    .logo {
                        width: 42px; height: 42px; border-radius: 11px; display: flex; align-items: center; justify-content: center;
                        background: linear-gradient(135deg, rgba(20,184,166,0.25), rgba(139,92,246,0.34));
                        border: 1px solid rgba(45,212,191,0.45); color: #2dd4bf; font-weight: 900; font-size: 19px;
                    }
                    .title { font-size: 20px; font-weight: 800; color: #fff; letter-spacing: -0.02em; }
                    .sub { font-size: 12.5px; color: #94a3b8; margin-top: 2px; }
                    .banner { padding: 10px 13px; border-radius: 10px; font-size: 12.5px; line-height: 1.55; margin-bottom: 14px; }
                    .banner.err { background: rgba(244,63,94,0.14); border: 1px solid rgba(244,63,94,0.42); color: #ffe4e6; }
                    .banner.warn { background: rgba(249,115,22,0.14); border: 1px solid rgba(249,115,22,0.42); color: #ffedd5; }
                    label.lbl { display: block; font-size: 12.5px; font-weight: 700; color: #dbe7fb; margin-bottom: 6px; }
                    input.inp {
                        width: 100%; padding: 10px 12px; border-radius: 10px; border: 1px solid rgba(148,163,184,0.30);
                        background: #0b0f20; color: #fff; font-size: 14px; outline: none; margin-bottom: 14px;
                    }
                    input.inp:focus { border-color: #2dd4bf; box-shadow: 0 0 0 3px rgba(20,184,166,0.18); }
                    input.inp:disabled { opacity: 0.55; cursor: not-allowed; }
                    .row { display: flex; align-items: center; justify-content: space-between; margin-bottom: 18px; font-size: 12.5px; color: #cbd5e1; }
                    .tag { padding: 2px 8px; border-radius: 6px; font-size: 11px; font-weight: 700; background: rgba(20,184,166,0.15); border: 1px solid rgba(45,212,191,0.34); color: #5eead4; }
                    button.submit {
                        width: 100%; padding: 11px 16px; border-radius: 10px; border: 1px solid rgba(45,212,191,0.45);
                        background: linear-gradient(135deg, #14b8a6 0%, #0d9488 100%); color: #042f2e;
                        font-weight: 800; font-size: 14px; cursor: pointer; box-shadow: 0 6px 20px rgba(20,184,166,0.28);
                    }
                    button.submit:hover { filter: brightness(1.07); }
                    button.submit:disabled { opacity: 0.5; cursor: not-allowed; filter: none; }
                    .sec-note {
                        margin-top: 16px; padding: 10px 12px; border-radius: 10px;
                        background: rgba(15,23,42,0.70); border: 1px solid rgba(148,163,184,0.18);
                        font-size: 11.5px; line-height: 1.55; color: #94a3b8;
                    }
                </style>
            </head>
            <body>
                <div class="card">
                    <div class="brand">
                        <div class="logo">⚡</div>
                        <div>
                            <div class="title">SchoolNetMonitor SOC</div>
                            <div class="sub">Hệ thống Giám sát Hạ tầng &amp; An ninh Mạng Trường học</div>
                        </div>
                    </div>
                    {{bannerHtml}}
                    <form method="post" action="/auth/login">
                        <input type="hidden" name="returnUrl" value="{{WebUtility.HtmlEncode(safeReturn)}}" />
                        <label class="lbl" for="u">Tên đăng nhập</label>
                        <input class="inp" id="u" type="text" name="username" required maxlength="64" autocomplete="username" placeholder="Nhập tài khoản quản trị hoặc giám sát" {{disabledAttr}} />
                        <label class="lbl" for="p">Mật khẩu</label>
                        <input class="inp" id="p" type="password" name="password" required maxlength="128" autocomplete="current-password" placeholder="Nhập mật khẩu..." {{disabledAttr}} />
                        <div class="row">
                            <label style="display:inline-flex; align-items:center; gap:6px; cursor:pointer;">
                                <input type="checkbox" name="rememberMe" value="true" checked {{disabledAttr}} />
                                <span>Duy trì phiên trực SOC</span>
                            </label>
                            <span class="tag">RBAC • Anti-BruteForce</span>
                        </div>
                        <button class="submit" type="submit" {{disabledAttr}}>Đăng nhập Trung tâm Giám sát</button>
                    </form>
                    <div class="sec-note">
                        🔒 Phiên đăng nhập được bảo vệ chống Brute-Force (khóa tạm IP 5 phút sau {{SocAuthService.MaxFailedLoginAttempts}} lần nhập sai liên tiếp). Đổi mật khẩu tại mục <strong>Cấu hình &rarr; Tài khoản SOC</strong>.
                    </div>
                </div>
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
