namespace SchoolNetMonitor.Web.Services;

public class SyslogCollectorHostedService : IHostedService
{
    private readonly SyslogCollectorService _syslogService;

    public SyslogCollectorHostedService(SyslogCollectorService syslogService)
    {
        _syslogService = syslogService;
    }

    public Task StartAsync(CancellationToken cancellationToken)
    {
        var cfg = _syslogService.GetSettings();
        if (cfg.AutoStart)
        {
            _syslogService.Start();
        }

        return Task.CompletedTask;
    }

    public Task StopAsync(CancellationToken cancellationToken)
    {
        _syslogService.Stop();
        return Task.CompletedTask;
    }
}
