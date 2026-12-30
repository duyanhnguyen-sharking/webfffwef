using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Radzen;
using SchoolNetMonitor.Web.Data;
using SchoolNetMonitor.Web.Hubs;
using SchoolNetMonitor.Web.Services;

var builder = WebApplication.CreateBuilder(args);
builder.WebHost.UseStaticWebAssets();

var appDataDir = Path.Combine(builder.Environment.ContentRootPath, "App_Data");
var keysDirectory = Path.Combine(appDataDir, "keys");
Directory.CreateDirectory(keysDirectory);
builder.Services.AddDataProtection()
    .PersistKeysToFileSystem(new DirectoryInfo(keysDirectory));

builder.Services.AddControllersWithViews(); 
builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(options =>
    {
        options.Cookie.Name = "SchoolNetMonitor.Auth";
        options.Cookie.HttpOnly = true;
        options.Cookie.SameSite = SameSiteMode.Lax;
        options.Cookie.SecurePolicy = CookieSecurePolicy.SameAsRequest;
        options.LoginPath = "/Login";
        options.AccessDeniedPath = "/AccessDenied";
        options.ExpireTimeSpan = TimeSpan.FromDays(7);
        options.SlidingExpiration = true;
    });
builder.Services.AddAuthorization();
builder.Services.AddCascadingAuthenticationState();
builder.Services.AddRazorComponents()
    .AddInteractiveServerComponents();
builder.Services.AddRadzenComponents();
builder.Services.AddSignalR();
builder.Services.AddHttpClient();

var legacyDbPath = Path.Combine(builder.Environment.ContentRootPath, "school_net_monitor.db");
var appDataDbPath = Path.Combine(appDataDir, "school_net_monitor.db");
if (!File.Exists(appDataDbPath) && File.Exists(legacyDbPath))
{
    try { File.Copy(legacyDbPath, appDataDbPath, overwrite: false); } catch { }
}

var connectionString = builder.Configuration.GetConnectionString("DefaultConnection")
    ?? $"Data Source={appDataDbPath};Default Timeout=30;Pooling=True";
builder.Services.AddDbContext<AppDbContext>(options => options.UseSqlite(connectionString));

builder.Services.AddSingleton<SocAuthService>();
builder.Services.AddSingleton<MonitoringStateService>();
builder.Services.AddSingleton<ThresholdSettingsService>();
builder.Services.AddSingleton<TelegramAlertService>();
builder.Services.AddSingleton<MaintenanceWindowService>();
builder.Services.AddSingleton<TelegramBotCommandService>();
builder.Services.AddSingleton<RealNetworkInspectorService>();
builder.Services.AddSingleton<SecurityAuditService>();
builder.Services.AddSingleton<SecurityWatchdogService>();
builder.Services.AddSingleton<UsbHardwareGuardService>();
builder.Services.AddSingleton<WifiRadarService>();
builder.Services.AddSingleton<LogIdsService>();
builder.Services.AddSingleton<PacketAnalyzerService>();
builder.Services.AddSingleton<AnomalyDetectionService>();
builder.Services.AddSingleton<AiBenchmarkService>();
builder.Services.AddSingleton<SlaReportService>();
builder.Services.AddSingleton<IspQualityService>();
builder.Services.AddSingleton<SchoolNetProxyService>();
builder.Services.AddSingleton<SyslogCollectorService>();
builder.Services.AddSingleton<DomainSecurityService>();
builder.Services.AddSingleton<SnmpMonitorService>();
builder.Services.AddSingleton<LabAgentService>();
builder.Services.AddSingleton<RootCauseCorrelationService>();
builder.Services.AddScoped<SocRoleGuard>();
builder.Services.AddScoped<NetworkProbeService>();
builder.Services.AddScoped<MonitoringCycleService>();
builder.Services.AddHostedService<MonitoringBackgroundService>();
builder.Services.AddHostedService<SecurityWatchdogBackgroundService>();
builder.Services.AddHostedService<UsbHardwareGuardBackgroundService>();
builder.Services.AddHostedService<WifiRadarBackgroundService>();
builder.Services.AddHostedService<IspQualityBackgroundService>();
builder.Services.AddHostedService<TelegramBotCommandBackgroundService>();
builder.Services.AddHostedService<SchoolNetProxyHostedService>();
builder.Services.AddHostedService<SyslogCollectorHostedService>();
builder.Services.AddHostedService<SnmpAgentHostedService>();

var app = builder.Build();

using (var scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
    var inspector = scope.ServiceProvider.GetRequiredService<RealNetworkInspectorService>();
    DbInitializer.Initialize(db, inspector);
}

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Home/Error");
    app.UseHsts();
}

app.UseWhen(
    ctx => !ctx.Request.Path.StartsWithSegments("/api/agent", StringComparison.OrdinalIgnoreCase),
    branch => branch.UseHttpsRedirection());
app.Use(async (context, next) =>
{
    var headers = context.Response.Headers;
    headers["X-Content-Type-Options"] = "nosniff";
    headers["X-Frame-Options"] = "SAMEORIGIN";
    headers["Referrer-Policy"] = "strict-origin-when-cross-origin";
    headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=()";
    headers["X-Permitted-Cross-Domain-Policies"] = "none";
    headers["Content-Security-Policy"] = "frame-ancestors 'self'; base-uri 'self'; form-action 'self'";
    await next();
});
app.UseStaticFiles();
app.UseMiddleware<RealAccessLogMiddleware>();
app.UseRouting();
app.UseAuthentication();
app.UseAuthorization();
app.UseAntiforgery();

app.MapHub<MonitoringHub>("/hubs/monitoring").RequireAuthorization();
app.MapRazorComponents<SchoolNetMonitor.Web.Components.App>()
    .AddInteractiveServerRenderMode()
    .RequireAuthorization();
app.MapControllerRoute(
    name: "default",
    pattern: "{controller=Home}/{action=Index}/{id?}");

app.Run();
