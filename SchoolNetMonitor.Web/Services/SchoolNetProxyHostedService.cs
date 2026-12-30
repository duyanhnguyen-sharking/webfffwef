namespace SchoolNetMonitor.Web.Services;

public class SchoolNetProxyHostedService : IHostedService
{
    private readonly SchoolNetProxyService _proxyService;

    public SchoolNetProxyHostedService(SchoolNetProxyService proxyService)
    {
        _proxyService = proxyService;
    }

    public Task StartAsync(CancellationToken cancellationToken)
    {
        var cfg = _proxyService.GetSettings();
        if (cfg.AutoStart)
        {
            _proxyService.Start();
        }

        return Task.CompletedTask;
    }

    public Task StopAsync(CancellationToken cancellationToken)
    {
        _proxyService.Stop();
        return Task.CompletedTask;
    }
}
