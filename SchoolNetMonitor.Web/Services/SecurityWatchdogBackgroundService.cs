namespace SchoolNetMonitor.Web.Services;

public class SecurityWatchdogBackgroundService : BackgroundService
{
    private readonly SecurityWatchdogService _watchdogService;
    private readonly ILogger<SecurityWatchdogBackgroundService> _logger;

    public SecurityWatchdogBackgroundService(
        SecurityWatchdogService watchdogService,
        ILogger<SecurityWatchdogBackgroundService> logger)
    {
        _watchdogService = watchdogService;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        // Delay slightly at startup so Kestrel finishes booting cleanly first.
        await Task.Delay(TimeSpan.FromSeconds(12), stoppingToken);

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                if (_watchdogService.IsDueForScheduledRun())
                {
                    await _watchdogService.RunWatchdogCycleAsync("Tự động định kỳ", stoppingToken);
                }
                else if (_watchdogService.IsDueForFastArpGuard())
                {
                    await _watchdogService.RunFastArpGuardCheckAsync("ARP Guard 30s", stoppingToken);
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Lỗi trong chu kỳ giám sát an ninh định kỳ (Watchdog / ARP Guard).");
            }

            await Task.Delay(TimeSpan.FromSeconds(10), stoppingToken);
        }
    }
}
