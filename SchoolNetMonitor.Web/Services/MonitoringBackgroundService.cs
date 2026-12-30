namespace SchoolNetMonitor.Web.Services;

public class MonitoringBackgroundService : BackgroundService
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly MonitoringStateService _stateService;
    private readonly ThresholdSettingsService _thresholdService;
    private readonly ILogger<MonitoringBackgroundService> _logger;

    public MonitoringBackgroundService(
        IServiceScopeFactory scopeFactory,
        MonitoringStateService stateService,
        ThresholdSettingsService thresholdService,
        ILogger<MonitoringBackgroundService> logger)
    {
        _scopeFactory = scopeFactory;
        _stateService = stateService;
        _thresholdService = thresholdService;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await Task.Delay(TimeSpan.FromSeconds(2), stoppingToken);

        while (!stoppingToken.IsCancellationRequested)
        {
            if (_stateService.AutoScanEnabled)
            {
                try
                {
                    using var scope = _scopeFactory.CreateScope();
                    var cycle = scope.ServiceProvider.GetRequiredService<MonitoringCycleService>();
                    await cycle.ExecuteCycleAsync(stoppingToken);
                }
                catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception ex)
                {
                    _logger.LogError(ex, "Lỗi trong chu kỳ giám sát tự động.");
                }
            }

            var intervalSec = _thresholdService.GetSettings().ScanIntervalSeconds;
            await Task.Delay(TimeSpan.FromSeconds(intervalSec), stoppingToken);
        }
    }
}
