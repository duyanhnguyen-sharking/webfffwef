namespace SchoolNetMonitor.Web.Models;

public class MaintenanceWindow
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Title { get; set; } = string.Empty;
    public string ScopeType { get; set; } = "Node"; // "All" | "Zone" | "Node"
    public int? TargetZoneId { get; set; }
    public int? TargetNodeId { get; set; }
    public string TargetDisplayName { get; set; } = string.Empty;
    public DateTime StartAtUtc { get; set; }
    public DateTime EndAtUtc { get; set; }
    public string StartAtVn { get; set; } = string.Empty;
    public string EndAtVn { get; set; } = string.Empty;
    public string Reason { get; set; } = string.Empty;
    public string CreatedAtVn { get; set; } = string.Empty;

    public bool IsActiveAt(DateTime utcNow) => StartAtUtc <= utcNow && utcNow <= EndAtUtc;
    public bool IsUpcomingAt(DateTime utcNow) => StartAtUtc > utcNow;
}

public class MaintenancePageViewModel
{
    public List<MaintenanceWindow> ActiveWindows { get; set; } = new();
    public List<MaintenanceWindow> UpcomingWindows { get; set; } = new();
    public List<MaintenanceWindow> PastWindows { get; set; } = new();
    public List<NetworkZone> Zones { get; set; } = new();
    public List<NetworkNode> Nodes { get; set; } = new();
    public string DefaultStartVnInput { get; set; } = string.Empty;
    public string DefaultEndVnInput { get; set; } = string.Empty;
}
