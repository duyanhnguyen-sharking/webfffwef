namespace SchoolNetMonitor.Web.Models;

public class LabAgentHeartbeatDto
{
    public string LabRoom { get; set; } = "Phòng Lab B201";
    public string SeatCode { get; set; } = "PC-01";
    public int? VlanId { get; set; } = 20;
    public string Hostname { get; set; } = string.Empty;
    public string IpAddress { get; set; } = string.Empty;
    public string MacAddress { get; set; } = "-";
    public string OsUser { get; set; } = string.Empty;
    public bool SystemProxyEnabled { get; set; }
    public string SystemProxyServer { get; set; } = string.Empty;
    public int RemovableUsbCount { get; set; }
    public string UsbSummary { get; set; } = string.Empty;
    public bool UsbRndisDetected { get; set; }
    public List<string> ForbiddenProcesses { get; set; } = new();
}

public class LabWorkstationState
{
    public string WorkstationId { get; set; } = string.Empty;
    public string LabRoom { get; set; } = string.Empty;
    public string SeatCode { get; set; } = string.Empty;
    public int? VlanId { get; set; }
    public string Hostname { get; set; } = string.Empty;
    public string IpAddress { get; set; } = string.Empty;
    public string MacAddress { get; set; } = "-";
    public string OsUser { get; set; } = string.Empty;
    public bool SystemProxyEnabled { get; set; }
    public string SystemProxyServer { get; set; } = string.Empty;
    public int RemovableUsbCount { get; set; }
    public string UsbSummary { get; set; } = string.Empty;
    public bool UsbRndisDetected { get; set; }
    public List<string> ForbiddenProcesses { get; set; } = new();

    public string Status { get; set; } = "Online"; // Online | Violation | Offline
    public string ViolationReason { get; set; } = string.Empty;
    public DateTime LastHeartbeatUtc { get; set; } = DateTime.UtcNow;
    public string LastHeartbeatVn { get; set; } = string.Empty;
}

public class LabAgentEventItem
{
    public string TimestampVn { get; set; } = string.Empty;
    public string Severity { get; set; } = "Critical";
    public string LabRoom { get; set; } = string.Empty;
    public string WorkstationLabel { get; set; } = string.Empty;
    public string Title { get; set; } = string.Empty;
    public string Details { get; set; } = string.Empty;
}

public class LabAgentSettings
{
    public string SharedApiKey { get; set; } = "snm-campus-lab-2026";
    public bool ExamStrictMode { get; set; }
    public bool LinkWithProxyExamMode { get; set; } = true;
    public bool ForbidUsbInExamMode { get; set; } = true;
    public bool RequireProxyInExamMode { get; set; } = true;
    public string ExpectedProxyPort { get; set; } = "8888";
    public int HeartbeatTimeoutSeconds { get; set; } = 45;
    public bool NotifyTelegram { get; set; } = true;
    public bool SyncAlertsToIncidents { get; set; } = true;
}

public class LabAgentPersistentState
{
    public List<LabWorkstationState> Workstations { get; set; } = new();
    public List<LabAgentEventItem> Events { get; set; } = new();
}
