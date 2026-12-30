namespace SchoolNetMonitor.Web.Models;

public enum NodeType
{
    Gateway,
    Proxy,
    Server,
    Switch,
    AccessPoint,
    Workstation
}

public enum NodeStatus
{
    Unknown,
    Online,
    Warning,
    Offline
}

public class NetworkNode
{
    public int Id { get; set; }
    public string Name { get; set; } = string.Empty;
    public string HostAddress { get; set; } = string.Empty;
    public int? Port { get; set; }
    public NodeType Type { get; set; } = NodeType.Server;

    public int ZoneId { get; set; }
    public NetworkZone? Zone { get; set; }

    public string BuildingLocation { get; set; } = string.Empty;
    public int? VlanId { get; set; }
    public bool SnmpEnabled { get; set; }
    public int SnmpPort { get; set; } = 161;
    public string SnmpCommunity { get; set; } = "public";

    /// <summary>
    /// Thiết bị cấp trên trực tiếp (dùng để phân tích nguyên nhân gốc - Root Cause).
    /// </summary>
    public int? ParentNodeId { get; set; }
    public NetworkNode? ParentNode { get; set; }
    public ICollection<NetworkNode> ChildNodes { get; set; } = new List<NetworkNode>();

    public NodeStatus Status { get; set; } = NodeStatus.Unknown;
    public double? LastLatencyMs { get; set; }
    public DateTime? LastCheckedAt { get; set; }
    public bool IsEnabled { get; set; } = true;

    public ICollection<MetricRecord> Metrics { get; set; } = new List<MetricRecord>();
    public ICollection<IncidentAlert> Alerts { get; set; } = new List<IncidentAlert>();
}
