using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using SchoolNetMonitor.Web.Services;

namespace SchoolNetMonitor.Web.Controllers;

[Authorize]
public class TrafficController : Controller
{
    private readonly RealNetworkInspectorService _inspector;

    public TrafficController(RealNetworkInspectorService inspector)
    {
        _inspector = inspector;
    }

    [HttpGet]
    public IActionResult LiveData()
    {
        var model = _inspector.GetTrafficOverview();
        return Json(model);
    }
}
