namespace SchoolNetMonitor.Web.Services;

public class UsbHardwareGuardBackgroundService : BackgroundService
{
    private readonly UsbHardwareGuardService _usbGuardService;
    private readonly ILogger<UsbHardwareGuardBackgroundService> _logger;

    public UsbHardwareGuardBackgroundService(
        UsbHardwareGuardService usbGuardService,
        ILogger<UsbHardwareGuardBackgroundService> logger)
    {
        _usbGuardService = usbGuardService;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            await Task.Delay(TimeSpan.FromSeconds(10), stoppingToken);
            if (_usbGuardService.GetSettings().Enabled)
            {
                await _usbGuardService.RunScanAsync("Khởi động", stoppingToken);
            }
        }
        catch (OperationCanceledException)
        {
            return;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Lỗi lượt quét USB Guard khởi động.");
        }

        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(2));
        while (await timer.WaitForNextTickAsync(stoppingToken))
        {
            try
            {
                if (_usbGuardService.ShouldRunBackgroundScan())
                {
                    await _usbGuardService.RunScanAsync("Cảm biến nền", stoppingToken);
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Lỗi vòng lặp cảm biến USB & Phần cứng.");
            }
        }
    }
}
