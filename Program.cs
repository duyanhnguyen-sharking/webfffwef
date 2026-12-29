using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Radzen;
using SchoolNetMonitor.Web.Data;
using SchoolNetMonitor.Web.Hubs;
using SchoolNetMonitor.Web.Services;

var builder = WebApplication.CreateBuilder(args);
builder.WebHost.UseStaticWebAssets();

var keysDirectory = Path.Combine(builder.Environment.ContentRootPath, "App_Data", "keys");
Directory.CreateDirectory(keysDirectory);
builder.Services.AddDataProtection()
    .PersistKeysToFileSystem(new DirectoryInfo(keysDirectory));

builder.Services.AddControllersWithViews(); 
builder.Services.AddRazorComponents()
    .AddInteractiveServerComponents();
builder.Services.AddRadzenComponents();
builder.Services.AddSignalR();
builder.Services.AddHttpClient();

var connectionString = builder.Configuration.GetConnectionString("DefaultConnection")
    ?? "Data Source=school_net_monitor.db";
builder.Services.AddDbContext<AppDbContext>(options => options.UseSqlite(connectionString));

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
builder.Services.AddSingleton<RootCauseCorrelationService>();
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

app.UseHttpsRedirection();
app.UseStaticFiles();
app.UseMiddleware<RealAccessLogMiddleware>();
app.UseRouting();
app.UseAuthorization();
app.UseAntiforgery();

app.MapHub<MonitoringHub>("/hubs/monitoring");
app.MapRazorComponents<SchoolNetMonitor.Web.Components.App>()
    .AddInteractiveServerRenderMode();
app.MapControllerRoute(
    name: "default",
    pattern: "{controller=Home}/{action=Index}/{id?}");

app.Run();
