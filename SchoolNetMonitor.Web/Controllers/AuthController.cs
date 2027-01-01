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
    [HttpGet("/dang-nhap")]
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
                <title>Đăng nhập SOC — Học viện Kỹ thuật &amp; Công nghệ An ninh</title>
                <link rel="icon" type="image/png" href="/images/hvktcnan-logo.png" />
                <style>
                    * { box-sizing: border-box; font-family: "Plus Jakarta Sans", "Inter", "Segoe UI", system-ui, -apple-system, sans-serif; }
                    html, body {
                        margin: 0; padding: 0; min-height: 100vh; color: #0f172a; -webkit-font-smoothing: antialiased;
                        background-color: #f1f5f9;
                        background-image:
                            radial-gradient(ellipse 65% 75% at 75% 48%, rgba(29, 78, 216, 0.13) 0%, rgba(15, 41, 66, 0.05) 45%, transparent 75%),
                            radial-gradient(ellipse 55% 65% at 22% 18%, rgba(14, 165, 233, 0.07) 0%, transparent 70%);
                    }
                    .login-grid {
                        display: grid; grid-template-columns: 1fr 1fr; min-height: 100vh; width: 100%;
                        max-width: 1360px; margin: 0 auto;
                    }
                    @media (max-width: 960px) {
                        .login-grid { grid-template-columns: 1fr; }
                        .right-pane { order: -1; min-height: 300px !important; padding: 32px 20px 10px !important; }
                        .orbital-stage { width: 230px !important; height: 230px !important; }
                        .academy-slot { width: 152px !important; height: 152px !important; }
                    }
                    /* LEFT PANE — Seamless Unified T1 Canvas + Clean White Form Card */
                    .left-pane {
                        background: transparent;
                        padding: 32px 28px; display: flex; flex-direction: column;
                        justify-content: space-between; align-items: center;
                    }
                    .brand-stack { display: flex; flex-direction: column; align-items: center; gap: 8px; text-decoration: none; }
                    .brand-word {
                        font-size: 11.5px; font-weight: 800; letter-spacing: 0.18em; color: #0f2942; text-transform: uppercase;
                    }
                    .brand-word span { color: #1d4ed8; font-weight: 700; }
                    .form-wrap {
                        width: 100%; max-width: 400px; margin: 24px 0; padding: 28px 26px;
                        background: #ffffff; border: 1px solid #e2e8f0; border-radius: 16px;
                        box-shadow: 0 12px 32px rgba(15, 41, 66, 0.07);
                    }
                    .head { text-align: center; margin-bottom: 20px; }
                    .title { font-size: 24px; font-weight: 700; color: #0f2942; letter-spacing: -0.025em; margin: 0; }
                    .sub { font-size: 12.5px; color: #64748b; margin-top: 6px; line-height: 1.5; }
                    .seg-track {
                        display: grid; grid-template-columns: 1fr 1fr; gap: 4px; padding: 4px;
                        background: #f1f5f9; border: 1px solid #e2e8f0; border-radius: 10px; margin-bottom: 16px;
                    }
                    .seg-btn {
                        border: 1px solid transparent; background: transparent; color: #64748b;
                        font-size: 12px; font-weight: 600; padding: 8px 10px; border-radius: 8px;
                        cursor: pointer; transition: all 0.16s ease;
                    }
                    .seg-btn:hover { color: #0f2942; }
                    .seg-btn.active {
                        background: #ffffff; color: #0f2942; border-color: #cbd5e1;
                        box-shadow: 0 1px 4px rgba(15, 41, 66, 0.08);
                    }
                    .banner {
                        padding: 11px 13px; border-radius: 9px; font-size: 12.5px; line-height: 1.55; margin-bottom: 14px;
                    }
                    .banner.err { background: #fef2f2; border: 1px solid #fecaca; color: #991b1b; }
                    .banner.warn { background: #fefce8; border: 1px solid #fde68a; color: #854d0e; }
                    .input-box {
                        display: flex; align-items: center; gap: 12px; padding: 8px 14px;
                        background: #ffffff; border: 1px solid #d1d5db; border-radius: 10px;
                        margin-bottom: 12px; transition: border-color 0.18s ease, box-shadow 0.18s ease;
                    }
                    .input-box:focus-within {
                        border-color: #1d4ed8; box-shadow: 0 0 0 3px rgba(29, 78, 216, 0.14);
                    }
                    .input-ico { width: 18px; height: 18px; color: #6b7280; flex-shrink: 0; }
                    .input-div { width: 1px; height: 28px; background: #e5e7eb; flex-shrink: 0; }
                    .input-col { flex: 1; min-width: 0; }
                    .input-lbl { display: block; font-size: 10.5px; font-weight: 500; color: #6b7280; line-height: 1.2; }
                    .inp {
                        width: 100%; border: none; outline: none; background: transparent;
                        color: #111827; font-size: 13.5px; font-weight: 500; padding: 3px 0 1px;
                    }
                    .inp::placeholder { color: #9ca3af; font-weight: 400; }
                    .inp:disabled { opacity: 0.55; cursor: not-allowed; }
                    .ok-check {
                        width: 20px; height: 20px; border-radius: 999px;
                        background: #ecfdf5; border: 1px solid #a7f3d0; color: #15803d;
                        display: inline-flex; align-items: center; justify-content: center;
                        opacity: 0; transition: opacity 0.18s ease; flex-shrink: 0;
                    }
                    .eye-btn {
                        border: none; background: transparent; color: #9ca3af; cursor: pointer;
                        font-size: 14px; padding: 2px 4px; flex-shrink: 0;
                    }
                    .eye-btn:hover { color: #111827; }
                    .row {
                        display: flex; align-items: center; justify-content: space-between; gap: 8px;
                        margin: 4px 0 16px; font-size: 12.5px; color: #4b5563;
                    }
                    .chk { display: inline-flex; align-items: center; gap: 7px; cursor: pointer; user-select: none; }
                    .chk input { accent-color: #1d4ed8; width: 14px; height: 14px; cursor: pointer; }
                    .role-tag { color: #1d4ed8; font-weight: 600; font-size: 12px; }
                    button.submit {
                        width: 100%; padding: 12px 16px; border-radius: 10px; border: 1px solid #1d4ed8;
                        background: #1d4ed8; color: #ffffff; font-weight: 600; font-size: 13.5px; cursor: pointer;
                        box-shadow: 0 4px 14px rgba(29, 78, 216, 0.22);
                        transition: background-color 0.18s ease, transform 0.08s ease, box-shadow 0.2s ease;
                    }
                    button.submit:hover { background: #1e40af; border-color: #1e40af; box-shadow: 0 6px 18px rgba(29, 78, 216, 0.30); }
                    button.submit:active { transform: translateY(1px); }
                    button.submit:disabled { opacity: 0.45; cursor: not-allowed; transform: none; }
                    .sec-sep {
                        display: flex; align-items: center; gap: 10px; margin: 18px 0 10px;
                        font-size: 11px; color: #9ca3af;
                    }
                    .sec-sep::before, .sec-sep::after { content: ""; flex: 1; height: 1px; background: #e5e7eb; }
                    .sec-pills { display: flex; flex-wrap: wrap; justify-content: center; gap: 7px; }
                    .sec-pill {
                        font-size: 11px; font-weight: 500; color: #374151;
                        background: #f9fafb; border: 1px solid #e5e7eb; border-radius: 999px; padding: 3px 10px;
                    }
                    .footer-copy {
                        font-size: 11.5px; color: #6b7280; text-align: center;
                        max-width: 390px; line-height: 1.6; margin: 0;
                    }
                    .footer-copy strong { color: #111827; font-weight: 600; }

                    /* RIGHT PANE — Seamless Unified T1 Canvas + Concentric Rings + 3D Spinning Academy Logo */
                    .right-pane {
                        background: transparent;
                        display: flex; flex-direction: column; align-items: center; justify-content: center;
                        padding: 40px 28px; position: relative; overflow: hidden;
                    }
                    .bg-halo {
                        position: absolute; width: 470px; height: 470px; border-radius: 999px;
                        border: 1px solid rgba(15, 41, 66, 0.08); pointer-events: none;
                    }
                    .orbital-stage {
                        position: relative; width: 344px; height: 344px;
                        display: flex; align-items: center; justify-content: center;
                    }
                    .ring-outer {
                        position: absolute; inset: 0; border-radius: 999px;
                        border: 1.5px dashed rgba(29, 78, 216, 0.30); pointer-events: none;
                        transition: transform 0.9s cubic-bezier(0.22, 1, 0.36, 1), border-color 0.35s ease;
                    }
                    .ring-mid {
                        position: absolute; inset: 26px; border-radius: 999px;
                        border: 1.5px solid rgba(15, 41, 66, 0.14); background: rgba(255, 255, 255, 0.55);
                        pointer-events: none;
                        transition: border-color 0.35s ease, transform 0.6s ease;
                    }
                    .ring-inner {
                        position: absolute; inset: 50px; border-radius: 999px;
                        border: 2.5px solid #cbd5e1; background: #ffffff;
                        box-shadow: 0 16px 38px rgba(15, 41, 66, 0.12); pointer-events: none;
                    }
                    .academy-slot {
                        position: relative; z-index: 10; width: 222px; height: 222px;
                        border-radius: 999px; display: flex; align-items: center; justify-content: center;
                        cursor: pointer; perspective: 900px;
                    }
                    .academy-spinner {
                        width: 100%; height: 100%; border-radius: 999px; padding: 8px;
                        display: flex; align-items: center; justify-content: center;
                        transition: transform 0.9s cubic-bezier(0.22, 1, 0.36, 1), filter 0.35s ease;
                        will-change: transform;
                    }
                    .academy-spinner img {
                        width: 100%; height: 100%; object-fit: contain; user-select: none; display: block;
                    }
                    .academy-slot:hover .academy-spinner {
                        transform: rotateY(360deg) scale(1.06);
                        filter: drop-shadow(0 12px 22px rgba(29, 78, 216, 0.22));
                    }
                    .orbital-stage:has(.academy-slot:hover) .ring-outer {
                        transform: rotate(-45deg) scale(1.03); border-color: #1d4ed8;
                    }
                    .orbital-stage:has(.academy-slot:hover) .ring-mid {
                        border-color: rgba(29, 78, 216, 0.35); transform: scale(1.02);
                    }
                    .academy-caption { margin-top: 26px; text-align: center; position: relative; z-index: 10; }
                    .academy-name {
                        font-size: 13.5px; font-weight: 800; letter-spacing: 0.06em;
                        color: #0f2942; text-transform: uppercase;
                    }
                    .academy-en { font-size: 12px; color: #475569; margin-top: 4px; }
                </style>
            </head>
            <body>
                <div class="login-grid">
                    <section class="left-pane">
                        <a class="brand-stack" href="/dang-nhap">
                            <img src="/images/hvktcnan-logo.png" alt="Logo Học viện" width="42" height="42" style="display:block; object-fit:contain;" />
                            <div class="brand-word">SCHOOLNET MONITOR <span>SOC</span></div>
                        </a>

                        <main class="form-wrap">
                            <div class="head">
                                <h1 class="title">Đăng nhập SOC</h1>
                                <div class="sub">Trung tâm vận hành &amp; giám sát hạ tầng mạng trường học</div>
                            </div>

                            <div class="seg-track">
                                <button type="button" id="seg-admin" class="seg-btn active" onclick="pickRole('admin')">Quản trị (Admin)</button>
                                <button type="button" id="seg-viewer" class="seg-btn" onclick="pickRole('viewer')">Giám sát (Viewer)</button>
                            </div>

                            {{bannerHtml}}

                            <form method="post" action="/auth/login">
                                <input type="hidden" name="{{WebUtility.HtmlEncode(afTokens.FormFieldName)}}" value="{{WebUtility.HtmlEncode(afTokens.RequestToken ?? string.Empty)}}" />
                                <input type="hidden" name="returnUrl" value="{{WebUtility.HtmlEncode(safeReturn)}}" />

                                <div class="input-box">
                                    <svg class="input-ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true">
                                        <path stroke-linecap="round" stroke-linejoin="round" d="M15.75 6a3.75 3.75 0 1 1-7.5 0 3.75 3.75 0 0 1 7.5 0ZM4.5 20.118a7.5 7.5 0 0 1 15 0A17.933 17.933 0 0 1 12 21.75c-2.676 0-5.216-.584-7.5-1.632Z"/>
                                    </svg>
                                    <div class="input-div"></div>
                                    <div class="input-col">
                                        <label class="input-lbl" for="u">Tên đăng nhập</label>
                                        <input class="inp" id="u" type="text" name="username" required maxlength="64" autocomplete="username" placeholder="Nhập tài khoản quản trị..." oninput="syncUserCheck()" {{disabledAttr}} />
                                    </div>
                                    <span id="u-ok" class="ok-check" aria-hidden="true">✓</span>
                                </div>

                                <div class="input-box">
                                    <svg class="input-ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true">
                                        <path stroke-linecap="round" stroke-linejoin="round" d="M16.5 10.5V6.75a4.5 4.5 0 1 0-9 0v3.75m-.75 11.25h10.5a2.25 2.25 0 0 0 2.25-2.25v-6.75a2.25 2.25 0 0 0-2.25-2.25H6.75a2.25 2.25 0 0 0-2.25 2.25v6.75a2.25 2.25 0 0 0 2.25 2.25Z"/>
                                    </svg>
                                    <div class="input-div"></div>
                                    <div class="input-col">
                                        <label class="input-lbl" for="p">Mật khẩu</label>
                                        <input class="inp" id="p" type="password" name="password" required maxlength="128" autocomplete="current-password" placeholder="Nhập mật khẩu..." {{disabledAttr}} />
                                    </div>
                                    <button type="button" class="eye-btn" onclick="togglePass()" title="Hiện/Ẩn mật khẩu">👁</button>
                                </div>

                                <div class="row">
                                    <label class="chk">
                                        <input type="checkbox" name="rememberMe" value="true" checked {{disabledAttr}} />
                                        <span>Duy trì phiên trực SOC</span>
                                    </label>
                                    <span class="role-tag">RBAC 2 Vai trò</span>
                                </div>

                                <button class="submit" type="submit" {{disabledAttr}}>Tiếp tục vào bảng điều khiển &rarr;</button>
                            </form>

                            <div class="sec-sep">Lớp Bảo vệ Xác thực</div>
                            <div class="sec-pills">
                                <span class="sec-pill">PBKDF2-100k</span>
                                <span class="sec-pill">Anti-CSRF</span>
                                <span class="sec-pill">Khóa IP 5p</span>
                            </div>
                        </main>

                        <p class="footer-copy">
                            Hệ thống Giám sát Hạ tầng &amp; An ninh Mạng nội bộ — Học viện Kỹ thuật và Công nghệ An ninh.
                            Bảo vệ chuẩn OWASP Headers &bull; tự động khóa tạm 5 phút sau <strong>{{SocAuthService.MaxFailedLoginAttempts}}</strong> lần nhập sai.
                        </p>
                    </section>

                    <aside class="right-pane">
                        <div class="bg-halo"></div>
                        <div class="orbital-stage">
                            <div class="ring-outer"></div>
                            <div class="ring-mid"></div>
                            <div class="ring-inner"></div>
                            <div class="academy-slot" title="Học viện Kỹ thuật và Công nghệ An ninh">
                                <div class="academy-spinner">
                                    <img src="/images/hvktcnan-logo.png" alt="Logo Học viện Kỹ thuật và Công nghệ An ninh" />
                                </div>
                            </div>
                        </div>
                        <div class="academy-caption">
                            <div class="academy-name">Học viện Kỹ thuật và Công nghệ An ninh</div>
                            <div class="academy-en">Academy of Security Engineering and Technology</div>
                        </div>
                    </aside>
                </div>

                <script>
                    function pickRole(role) {
                        var a = document.getElementById('seg-admin');
                        var v = document.getElementById('seg-viewer');
                        var u = document.getElementById('u');
                        if (role === 'admin') {
                            a.classList.add('active'); v.classList.remove('active');
                            if (u) u.placeholder = 'Nhập tài khoản quản trị...';
                        } else {
                            v.classList.add('active'); a.classList.remove('active');
                            if (u) u.placeholder = 'Nhập tài khoản giám sát...';
                        }
                    }
                    function syncUserCheck() {
                        var u = document.getElementById('u');
                        var ok = document.getElementById('u-ok');
                        if (u && ok) ok.style.opacity = u.value.trim().length >= 3 ? '1' : '0';
                    }
                    function togglePass() {
                        var p = document.getElementById('p');
                        if (p) p.type = p.type === 'password' ? 'text' : 'password';
                    }
                </script>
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
            return Redirect($"/dang-nhap?error=3&returnUrl={Uri.EscapeDataString(safeRet)}");
        }

        var (allowed, activeRetrySeconds, _) = _authService.CheckLoginAllowed(clientIp);
        if (!allowed)
        {
            _logger.LogWarning("SOC Auth: Blocked login attempt from locked IP {ClientIp} (retry in {RetrySeconds}s).", clientIp, activeRetrySeconds);
            return Redirect($"/dang-nhap?error=2&retry={activeRetrySeconds}&returnUrl={Uri.EscapeDataString(safeRet)}");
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
                return Redirect($"/dang-nhap?error=2&retry={retrySeconds}&returnUrl={Uri.EscapeDataString(safeRet)}");
            }

            return Redirect($"/dang-nhap?error=1&rem={remaining}&returnUrl={Uri.EscapeDataString(safeRet)}");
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
        return Redirect("/dang-nhap");
    }

    private static string NormalizeReturnUrl(string? returnUrl)
    {
        if (string.IsNullOrWhiteSpace(returnUrl)
            || !returnUrl.StartsWith('/')
            || returnUrl.StartsWith("//")
            || returnUrl.StartsWith("/Login", StringComparison.OrdinalIgnoreCase)
            || returnUrl.StartsWith("/dang-nhap", StringComparison.OrdinalIgnoreCase)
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
