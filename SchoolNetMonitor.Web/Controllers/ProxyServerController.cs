using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using SchoolNetMonitor.Web.Services;

namespace SchoolNetMonitor.Web.Controllers;

[Authorize(Roles = "Admin")]
public class ProxyServerController : Controller
{
    private readonly SchoolNetProxyService _proxyService;

    public ProxyServerController(SchoolNetProxyService proxyService)
    {
        _proxyService = proxyService;
    }

    [HttpGet]
    public IActionResult Snapshot()
    {
        var cfg = _proxyService.GetSettings();
        var runtime = _proxyService.GetRuntimeSnapshot();
        return Json(new
        {
            isRunning = runtime.IsRunning,
            listenEndpoint = runtime.ListenEndpoint,
            startedAtVn = runtime.StartedAtVn,
            lastError = runtime.LastError,
            examModeEnabled = cfg.ExamModeEnabled,
            activeTunnels = runtime.ActiveTunnels,
            totalRequests = runtime.TotalRequests,
            allowedRequests = runtime.AllowedRequests,
            blockedRequests = runtime.BlockedRequests,
            errorRequests = runtime.ErrorRequests,
            totalBytesTransferred = runtime.TotalBytesTransferred,
            squidLogSizeBytes = runtime.SquidLogSizeBytes,
            topDomains = runtime.TopDomains,
            topClients = runtime.TopClients,
            recentRequests = runtime.RecentRequests.Take(50)
        });
    }
}
