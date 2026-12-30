using System.Text.Json;
using System.Threading.Channels;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using SchoolNetMonitor.Web.Data;
using SchoolNetMonitor.Web.Models;
using SchoolNetMonitor.Web.Services;

namespace SchoolNetMonitor.Web.Controllers;

[Authorize]
public class WallController : Controller
{
    private static readonly JsonSerializerOptions CamelJsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    private readonly AppDbContext _db;
    private readonly MonitoringCycleService _cycleService;
    private readonly SlaReportService _slaService;
    private readonly MonitoringStateService _stateService;

    public WallController(
        AppDbContext db,
        MonitoringCycleService cycleService,
        SlaReportService slaService,
        MonitoringStateService stateService)
    {
        _db = db;
        _cycleService = cycleService;
        _slaService = slaService;
        _stateService = stateService;
    }

    [HttpGet]
    public async Task<IActionResult> Index(CancellationToken ct)
    {
        var snapshot = await _cycleService.BuildSnapshotAsync(ct);
        var sla = await _slaService.BuildReportAsync(_db, 7, ct);
        ViewBag.SlaUptime7d = sla.OverallUptimePercent;
        ViewBag.SlaMttr = sla.MttrFormatted;
        return View(snapshot);
    }

    /// <summary>
    /// Luồng đẩy dữ liệu thời gian thực SSE thuần HTML5 (100% nội bộ, không phụ thuộc CDN Internet).
    /// </summary>
    [HttpGet]
    public async Task Stream(CancellationToken ct)
    {
        Response.Headers.ContentType = "text/event-stream; charset=utf-8";
        Response.Headers.CacheControl = "no-cache";
        Response.Headers.Connection = "keep-alive";

        var channel = Channel.CreateBounded<DashboardSnapshotDto>(new BoundedChannelOptions(2)
        {
            FullMode = BoundedChannelFullMode.DropOldest
        });

        void Handler(DashboardSnapshotDto snapshot) => channel.Writer.TryWrite(snapshot);
        _stateService.OnSnapshotUpdated += Handler;

        try
        {
            await Response.WriteAsync(": connected\n\n", ct);
            await Response.Body.FlushAsync(ct);

            while (!ct.IsCancellationRequested)
            {
                using var heartbeatCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                heartbeatCts.CancelAfter(TimeSpan.FromSeconds(25));

                try
                {
                    if (await channel.Reader.WaitToReadAsync(heartbeatCts.Token))
                    {
                        while (channel.Reader.TryRead(out var snap))
                        {
                            var payload = JsonSerializer.Serialize(snap, CamelJsonOptions);
                            await Response.WriteAsync($"data: {payload}\n\n", ct);
                        }
                        await Response.Body.FlushAsync(ct);
                    }
                }
                catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                {
                    await Response.WriteAsync(": ping\n\n", ct);
                    await Response.Body.FlushAsync(ct);
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Client closed tab
        }
        finally
        {
            _stateService.OnSnapshotUpdated -= Handler;
            channel.Writer.TryComplete();
        }
    }
}
