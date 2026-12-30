namespace SchoolNetMonitor.Web.Models;

public class SnmpTargetProfile
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..10];
    public string Name { get; set; } = string.Empty;
    public string Host { get; set; } = "127.0.0.1";
    public int Port { get; set; } = 1161;
    public string Community { get; set; } = "public";
    public string BuildingLocation { get; set; } = "Tòa A - Phòng Server";
    public int? VlanId { get; set; } = 10;
}

public class SnmpInterfaceRow
{
    public int IfIndex { get; set; }
    public string IfDescr { get; set; } = string.Empty;
    public long SpeedBps { get; set; }
    public double SpeedMbps => SpeedBps > 0 ? Math.Round(SpeedBps / 1_000_000.0, 1) : 0;
    public int AdminStatus { get; set; } = 1; // 1=up, 2=down
    public int OperStatus { get; set; } = 1;  // 1=up, 2=down
    public string StatusText => OperStatus == 1 ? "UP" : (AdminStatus == 2 ? "ADMIN DOWN" : "DOWN");
    public ulong InOctets { get; set; }
    public ulong OutOctets { get; set; }
    public ulong InErrors { get; set; }
    public ulong OutErrors { get; set; }
    public double? RxMbps { get; set; }
    public double? TxMbps { get; set; }
    public double? UtilizationPct { get; set; }
}

public class SnmpPollReport
{
    public bool IsReachable { get; set; }
    public string TargetLabel { get; set; } = string.Empty;
    public string Host { get; set; } = string.Empty;
    public int Port { get; set; } = 161;
    public string PolledAtVn { get; set; } = string.Empty;
    public double RoundtripMs { get; set; }
    public string ErrorMessage { get; set; } = string.Empty;
    public string SysName { get; set; } = "-";
    public string SysDescr { get; set; } = "-";
    public string SysLocation { get; set; } = "-";
    public uint SysUpTimeTicks { get; set; }
    public string SysUpTimeFormatted { get; set; } = "-";
    public int TotalPorts => Interfaces.Count;
    public int UpPorts => Interfaces.Count(i => i.OperStatus == 1);
    public int DownPorts => Interfaces.Count(i => i.OperStatus != 1);
    public ulong TotalPacketErrors => Interfaces.Aggregate(0UL, (acc, x) => acc + x.InErrors + x.OutErrors);
    public List<SnmpInterfaceRow> Interfaces { get; set; } = new();
}

public class SnmpMonitorSettings
{
    public bool EnableBuiltInLocalAgent { get; set; } = true;
    public int LocalAgentPort { get; set; } = 1161;
    public string LocalAgentCommunity { get; set; } = "public";
    public List<SnmpTargetProfile> SavedTargets { get; set; } = new();
}
