using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using SchoolNetMonitor.Web.Services;

namespace SchoolNetMonitor.Web.Controllers;

public class HomeController : Controller
{
    private readonly MonitoringCycleService _cycleService;

    public HomeController(MonitoringCycleService cycleService)
    {
        _cycleService = cycleService;
    }

    [Authorize]
    [HttpGet]
    public async Task<IActionResult> Snapshot(CancellationToken ct)
    {
        var snapshot = await _cycleService.BuildSnapshotAsync(ct);
        return Json(snapshot);
    }

    [AllowAnonymous]
    [ResponseCache(Duration = 0, Location = ResponseCacheLocation.None, NoStore = true)]
    public IActionResult Error()
    {
        return View();
    }
}
