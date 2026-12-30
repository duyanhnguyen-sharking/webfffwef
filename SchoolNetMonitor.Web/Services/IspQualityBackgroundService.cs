using Microsoft.EntityFrameworkCore;
using SchoolNetMonitor.Web.Data;

namespace SchoolNetMonitor.Web.Services;

public class IspQualityBackgroundService : BackgroundService
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly IspQualityService _ispService;
    private readonly ILogger<IspQualityBackgroundService> _logger;

    public IspQualityBackgroundService(
        IServiceScopeFactory scopeFactory,
        IspQualityService ispService,
        ILogger<IspQualityBackgroundService> logger)
    {
        _scopeFactory = scopeFactory;
        _ispService = ispService;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        // Delay slightly so Kestrel & DB startup finish cleanly first.
        await Task.Delay(TimeSpan.FromSeconds(15), stoppingToken);

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                var settings = _ispService.GetSettings();
                if (settings.Enabled)
                {
                    using var scope = _scopeFactory.CreateScope();
                    var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
                    var lastTime = await db.IspQualityRecords
                        .OrderByDescending(r => r.MeasuredAtUtc)
                        .Select(r => (DateTime?)r.MeasuredAtUtc)
                        .FirstOrDefaultAsync(stoppingToken);

                    if (!lastTime.HasValue || (DateTime.UtcNow - lastTime.Value).TotalMinutes >= settings.IntervalMinutes)
                    {
                        await _ispService.MeasureAndSaveAsync(db, "Tự động định kỳ", stoppingToken);
                    }
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Lỗi trong chu kỳ đo chất lượng Internet định kỳ.");
            }

            await Task.Delay(TimeSpan.FromSeconds(30), stoppingToken);
        }
    }
}
