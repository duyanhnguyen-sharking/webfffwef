using System.Text;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using SchoolNetMonitor.Web.Models;
using SchoolNetMonitor.Web.Services;

namespace SchoolNetMonitor.Web.Controllers;

[ApiController]
[Route("api/agent")]
public class LabAgentApiController : ControllerBase
{
    private readonly LabAgentService _agentService;

    public LabAgentApiController(LabAgentService agentService)
    {
        _agentService = agentService;
    }

    [AllowAnonymous]
    [HttpPost("heartbeat")]
    public async Task<IActionResult> ReceiveHeartbeat(
        [FromBody] LabAgentHeartbeatDto payload,
        CancellationToken ct)
    {
        var apiKey = Request.Headers["X-Agent-Key"].FirstOrDefault();
        if (!_agentService.ValidateApiKey(apiKey))
        {
            return Unauthorized(new { ok = false, error = "Sai hoặc thiếu khóa X-Agent-Key." });
        }

        var remoteIp = HttpContext.Connection.RemoteIpAddress?.MapToIPv4().ToString() ?? "127.0.0.1";
        var state = await _agentService.ProcessHeartbeatAsync(payload, remoteIp, ct);

        return Ok(new
        {
            ok = true,
            workstationId = state.WorkstationId,
            status = state.Status,
            examMode = _agentService.IsExamModeEffective(),
            violation = state.ViolationReason
        });
    }

    [Authorize(Roles = "Admin")]
    [HttpGet("script")]
    public IActionResult DownloadAgentScript([FromQuery] string? room = "Phòng Lab B201", [FromQuery] int vlan = 20)
    {
        var baseUrl = $"{Request.Scheme}://{Request.Host}";
        var script = _agentService.BuildPowerShellAgentScript(baseUrl, room ?? "Phòng Lab B201", vlan);
        var bytes = Encoding.UTF8.GetPreamble().Concat(Encoding.UTF8.GetBytes(script)).ToArray();
        return File(bytes, "text/plain; charset=utf-8", "SchoolNetLabAgent.ps1");
    }
}
