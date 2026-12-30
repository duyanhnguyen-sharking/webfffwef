namespace SchoolNetMonitor.Web.Models;

public enum AlertSeverity
{
    Info,
    Warning,
    Critical
}

public class IncidentAlert
{
    public int Id { get; set; }
    public int NodeId { get; set; }
    public NetworkNode? Node { get; set; }

    public string Title { get; set; } = string.Empty;
    public AlertSeverity Severity { get; set; } = AlertSeverity.Warning;
    public string RootCauseHint { get; set; } = string.Empty;
    public string SuggestedAction { get; set; } = string.Empty;

    public bool IsResolved { get; set; }
    public int OccurrenceCount { get; set; } = 1;
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
    public DateTime LastSeenAt { get; set; } = DateTime.UtcNow;
    public DateTime? ResolvedAt { get; set; }
}
