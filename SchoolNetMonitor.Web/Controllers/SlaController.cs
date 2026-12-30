using Microsoft.AspNetCore.Mvc;
using SchoolNetMonitor.Web.Data;
using SchoolNetMonitor.Web.Services;

namespace SchoolNetMonitor.Web.Controllers;

public class SlaController : Controller
{
    private readonly AppDbContext _db;
    private readonly SlaReportService _slaService;

    public SlaController(AppDbContext db, SlaReportService slaService)
    {
        _db = db;
        _slaService = slaService;
    }

    [HttpGet]
    public async Task<IActionResult> DownloadCsv(int days = 7, CancellationToken ct = default)
    {
        var model = await _slaService.BuildReportAsync(_db, days, ct);
        var bytes = _slaService.BuildCsvBytes(model);
        var fileName = $"schoolnet-sla-{model.SelectedDays}d-{DateTime.UtcNow:yyyyMMdd-HHmmss}.csv";
        return File(bytes, "text/csv; charset=utf-8", fileName);
    }
}
