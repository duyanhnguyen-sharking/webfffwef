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

    public AuthController(SocAuthService authService)
    {
        _authService = authService;
    }

    [HttpPost("/auth/login")]
    [IgnoreAntiforgeryToken]
    public async Task<IActionResult> Login(
        [FromForm] string? username,
        [FromForm] string? password,
        [FromForm] bool rememberMe = true,
        [FromForm] string? returnUrl = "/")
    {
        var account = _authService.ValidateCredentials(username, password);
        if (account == null)
        {
            var safeRet = NormalizeReturnUrl(returnUrl);
            return Redirect($"/Login?error=1&returnUrl={Uri.EscapeDataString(safeRet)}");
        }

        var claims = new List<Claim>
        {
            new(ClaimTypes.Name, account.Username),
            new("DisplayName", account.DisplayName),
            new(ClaimTypes.Role, account.Role)
        };

        var identity = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
        var principal = new ClaimsPrincipal(identity);

        // Role Viewer (TV Wall) giữ phiên dài 30 ngày để treo màn hình trực CNTT không bị văng phiên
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
            || returnUrl.StartsWith("/Login", StringComparison.OrdinalIgnoreCase))
        {
            return "/";
        }

        return returnUrl;
    }
}
