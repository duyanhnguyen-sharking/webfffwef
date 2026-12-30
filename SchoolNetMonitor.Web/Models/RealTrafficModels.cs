namespace SchoolNetMonitor.Web.Models;

public class ActiveNetworkProfile
{
    public string InterfaceName { get; set; } = "Không xác định";
    public string Description { get; set; } = string.Empty;
    public string NetworkType { get; set; } = string.Empty;
    public string LocalIpAddress { get; set; } = string.Empty;
    public string SubnetMask { get; set; } = string.Empty;
    public string GatewayIp { get; set; } = string.Empty;
    public List<string> DnsServers { get; set; } = new();
    public long LinkSpeedMbps { get; set; }
}

public class NetworkAdapterInfo
{
    public string Id { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;
    public string Type { get; set; } = string.Empty;
    public long SpeedMbps { get; set; }
    public string LocalIp { get; set; } = string.Empty;
    public string GatewayIp { get; set; } = string.Empty;
    public double DownloadKBps { get; set; }
    public double UploadKBps { get; set; }
    public double TotalReceivedMb { get; set; }
    public double TotalSentMb { get; set; }
    public long ErrorsAndDiscards { get; set; }
}

public class ActiveTcpConnectionInfo
{
    public string LocalEndpoint { get; set; } = string.Empty;
    public string RemoteAddress { get; set; } = string.Empty;
    public int RemotePort { get; set; }
    public string State { get; set; } = string.Empty;
}

public class RemotePeerSummary
{
    public string RemoteAddress { get; set; } = string.Empty;
    public int ConnectionCount { get; set; }
    public int EstablishedCount { get; set; }
    public string PortsSample { get; set; } = string.Empty;
    public bool IsSuspicious { get; set; }
}

public class TrafficOverviewViewModel
{
    public ActiveNetworkProfile Profile { get; set; } = new();
    public List<NetworkAdapterInfo> Adapters { get; set; } = new();
    public double TotalDownloadKBps { get; set; }
    public double TotalUploadKBps { get; set; }
    public int TotalActiveTcpConnections { get; set; }
    public int EstablishedTcpConnections { get; set; }
    public int ListeningPortsCount { get; set; }
    public int SuspiciousTcpThreshold { get; set; } = 35;
    public List<RemotePeerSummary> TopRemotePeers { get; set; } = new();
    public List<ActiveTcpConnectionInfo> ActiveConnections { get; set; } = new();
    public List<int> ListeningPorts { get; set; } = new();
    public List<ListeningPortGroup> ListeningPortGroups { get; set; } = new();
}

public class ListeningPortInfo
{
    public int Port { get; set; }
    public string BindScope { get; set; } = string.Empty;
    public bool IsExposedToLan { get; set; }
    public List<string> BindAddresses { get; set; } = new();
    public int? ProcessId { get; set; }
    public string ProcessName { get; set; } = string.Empty;
    public string GroupKey { get; set; } = string.Empty;
    public string GroupTitle { get; set; } = string.Empty;
    public string ServiceName { get; set; } = string.Empty;
    public string ShortTag { get; set; } = string.Empty;
    public string DescriptionVi { get; set; } = string.Empty;
    public string SecurityLevel { get; set; } = "Nội bộ";
    public string SecurityAdviceVi { get; set; } = string.Empty;
    public bool LikelyWebService { get; set; }
    public string? SuggestedWebUrl { get; set; }
}

public class ListeningPortGroup
{
    public string GroupKey { get; set; } = string.Empty;
    public string Title { get; set; } = string.Empty;
    public string Icon { get; set; } = "lan";
    public string AccentClass { get; set; } = "violet";
    public string SummaryVi { get; set; } = string.Empty;
    public int SortOrder { get; set; }
    public List<ListeningPortInfo> Ports { get; set; } = new();
}

public class DiscoveredLanDevice
{
    public string IpAddress { get; set; } = string.Empty;
    public string Hostname { get; set; } = string.Empty;
    public string MacAddress { get; set; } = string.Empty;
    public string RoleHint { get; set; } = string.Empty;
    public long LatencyMs { get; set; }
    public bool AlreadyMonitored { get; set; }
}
