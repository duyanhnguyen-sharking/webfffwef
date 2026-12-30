namespace SchoolNetMonitor.Web.Services;

public class WifiRadarBackgroundService : BackgroundService
{
    private readonly WifiRadarService _wifiRadarService;
    private readonly ILogger<WifiRadarBackgroundService> _logger;

    public WifiRadarBackgroundService(
        WifiRadarService wifiRadarService,
        ILogger<WifiRadarBackgroundService> logger)
    {
        _wifiRadarService = wifiRadarService;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            await Task.Delay(TimeSpan.FromSeconds(18), stoppingToken);
            if (_wifiRadarService.GetSettings().Enabled)
            {
                await _wifiRadarService.RunScanAsync("Khởi động", refreshRadio: false, stoppingToken);
            }
        }
        catch (OperationCanceledException)
        {
            return;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Lỗi lượt quét Radar Wi-Fi khởi động.");
        }

        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(15));
        while (await timer.WaitForNextTickAsync(stoppingToken))
        {
            try
            {
                if (_wifiRadarService.IsDueForBackgroundScan())
                {
                    await _wifiRadarService.RunScanAsync("Quét định kỳ", refreshRadio: false, stoppingToken);
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Lỗi vòng lặp nền Radar Wi-Fi.");
            }
        }
    }
}
