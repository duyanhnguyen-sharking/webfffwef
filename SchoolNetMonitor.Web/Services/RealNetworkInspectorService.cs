using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using SchoolNetMonitor.Web.Models;

namespace SchoolNetMonitor.Web.Services;

public partial class RealNetworkInspectorService
{
    private sealed record AdapterCounterSnapshot(DateTime TimestampUtc, long BytesReceived, long BytesSent);

    private readonly Dictionary<string, AdapterCounterSnapshot> _previousCounters = new();
    private readonly object _counterLock = new();
    private readonly ThresholdSettingsService _thresholdService;

    public RealNetworkInspectorService(ThresholdSettingsService thresholdService)
    {
        _thresholdService = thresholdService;
    }

    public ActiveNetworkProfile GetActiveNetworkProfile()
    {
        try
        {
            var candidates = NetworkInterface.GetAllNetworkInterfaces()
                .Where(n => n.OperationalStatus == OperationalStatus.Up
                            && n.NetworkInterfaceType != NetworkInterfaceType.Loopback
                            && n.NetworkInterfaceType != NetworkInterfaceType.Tunnel)
                .Select(n => new { Nic = n, Props = n.GetIPProperties() })
                .OrderByDescending(x => x.Props.GatewayAddresses.Any(g => g.Address.AddressFamily == AddressFamily.InterNetwork))
                .ThenByDescending(x => x.Nic.Speed)
                .ToList();

            var primary = candidates.FirstOrDefault();
            if (primary == null)
            {
                return new ActiveNetworkProfile();
            }

            var ipv4Unicast = primary.Props.UnicastAddresses
                .FirstOrDefault(u => u.Address.AddressFamily == AddressFamily.InterNetwork);

            var gateway = primary.Props.GatewayAddresses
                .Select(g => g.Address)
                .FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork && !a.Equals(IPAddress.Any));

            var dnsList = primary.Props.DnsAddresses
                .Where(a => a.AddressFamily == AddressFamily.InterNetwork)
                .Select(a => a.ToString())
                .Distinct()
                .ToList();

            return new ActiveNetworkProfile
            {
                InterfaceName = primary.Nic.Name,
                Description = primary.Nic.Description,
                NetworkType = primary.Nic.NetworkInterfaceType.ToString(),
                LocalIpAddress = ipv4Unicast?.Address.ToString() ?? string.Empty,
                SubnetMask = ipv4Unicast?.IPv4Mask?.ToString() ?? string.Empty,
                GatewayIp = gateway?.ToString() ?? string.Empty,
                DnsServers = dnsList,
                LinkSpeedMbps = primary.Nic.Speed > 0 ? primary.Nic.Speed / 1_000_000 : 0
            };
        }
        catch
        {
            return new ActiveNetworkProfile();
        }
    }

    public (List<NetworkAdapterInfo> Adapters, double TotalDownloadKBps, double TotalUploadKBps) GetAdaptersWithRates()
    {
        var result = new List<NetworkAdapterInfo>();
        double totalDown = 0;
        double totalUp = 0;
        var now = DateTime.UtcNow;

        try
        {
            var nics = NetworkInterface.GetAllNetworkInterfaces()
                .Where(n => n.OperationalStatus == OperationalStatus.Up
                            && n.NetworkInterfaceType != NetworkInterfaceType.Loopback)
                .OrderByDescending(n => n.Speed);

            lock (_counterLock)
            {
                foreach (var nic in nics)
                {
                    var stats = nic.GetIPStatistics();
                    var props = nic.GetIPProperties();
                    var localIp = props.UnicastAddresses
                        .FirstOrDefault(u => u.Address.AddressFamily == AddressFamily.InterNetwork)?
                        .Address.ToString() ?? "-";
                    var gatewayIp = props.GatewayAddresses
                        .FirstOrDefault(g => g.Address.AddressFamily == AddressFamily.InterNetwork)?
                        .Address.ToString() ?? "-";

                    double downKBps = 0;
                    double upKBps = 0;

                    if (_previousCounters.TryGetValue(nic.Id, out var prev))
                    {
                        var seconds = (now - prev.TimestampUtc).TotalSeconds;
                        if (seconds >= 0.3)
                        {
                            var deltaRx = Math.Max(0, stats.BytesReceived - prev.BytesReceived);
                            var deltaTx = Math.Max(0, stats.BytesSent - prev.BytesSent);
                            downKBps = Math.Round((deltaRx / 1024.0) / seconds, 1);
                            upKBps = Math.Round((deltaTx / 1024.0) / seconds, 1);
                        }
                    }

                    _previousCounters[nic.Id] = new AdapterCounterSnapshot(now, stats.BytesReceived, stats.BytesSent);

                    totalDown += downKBps;
                    totalUp += upKBps;

                    result.Add(new NetworkAdapterInfo
                    {
                        Id = nic.Id,
                        Name = nic.Name,
                        Description = nic.Description,
                        Type = nic.NetworkInterfaceType.ToString(),
                        SpeedMbps = nic.Speed > 0 ? nic.Speed / 1_000_000 : 0,
                        LocalIp = localIp,
                        GatewayIp = gatewayIp,
                        DownloadKBps = downKBps,
                        UploadKBps = upKBps,
                        TotalReceivedMb = Math.Round(stats.BytesReceived / (1024.0 * 1024.0), 1),
                        TotalSentMb = Math.Round(stats.BytesSent / (1024.0 * 1024.0), 1),
                        ErrorsAndDiscards = stats.IncomingPacketsWithErrors
                            + stats.OutgoingPacketsWithErrors
                            + stats.IncomingPacketsDiscarded
                            + (OperatingSystem.IsMacOS() ? 0 : stats.OutgoingPacketsDiscarded)
                    });
                }
            }
        }
        catch
        {
            // Bỏ qua nếu môi trường hạn chế truy cập bộ đếm card mạng.
        }

        return (result, Math.Round(totalDown, 1), Math.Round(totalUp, 1));
    }

    public TrafficOverviewViewModel GetTrafficOverview(bool includePortGroups = true)
    {
        var profile = GetActiveNetworkProfile();
        var (adapters, totalDown, totalUp) = GetAdaptersWithRates();

        var connections = new List<ActiveTcpConnectionInfo>();
        var listeningPorts = new List<int>();
        var listeningPortGroups = new List<ListeningPortGroup>();

        try
        {
            var ipProps = IPGlobalProperties.GetIPGlobalProperties();
            connections = ipProps.GetActiveTcpConnections()
                .Select(c => new ActiveTcpConnectionInfo
                {
                    LocalEndpoint = $"{c.LocalEndPoint.Address}:{c.LocalEndPoint.Port}",
                    RemoteAddress = c.RemoteEndPoint.Address.ToString(),
                    RemotePort = c.RemoteEndPoint.Port,
                    State = c.State.ToString()
                })
                .OrderByDescending(c => c.State == nameof(TcpState.Established))
                .ThenBy(c => c.RemoteAddress)
                .ToList();

            var rawListeners = ipProps.GetActiveTcpListeners();
            listeningPorts = rawListeners
                .Select(l => l.Port)
                .Distinct()
                .OrderBy(p => p)
                .ToList();

            if (includePortGroups)
            {
                listeningPortGroups = BuildListeningPortGroups(rawListeners);
            }
        }
        catch
        {
            // Fallback an toàn nếu OS/sandbox từ chối liệt kê socket toàn cục.
        }

        var tcpThreshold = _thresholdService.GetSettings().SuspiciousTcpConnectionsPerIp;
        var topPeers = connections
            .Where(c => !IsLoopbackAddress(c.RemoteAddress))
            .GroupBy(c => c.RemoteAddress)
            .Select(g => new RemotePeerSummary
            {
                RemoteAddress = g.Key,
                ConnectionCount = g.Count(),
                EstablishedCount = g.Count(x => x.State == nameof(TcpState.Established)),
                PortsSample = string.Join(", ", g.Select(x => x.RemotePort).Distinct().Take(5)),
                IsSuspicious = g.Count() >= tcpThreshold
            })
            .OrderByDescending(p => p.ConnectionCount)
            .Take(15)
            .ToList();

        return new TrafficOverviewViewModel
        {
            Profile = profile,
            Adapters = adapters,
            TotalDownloadKBps = totalDown,
            TotalUploadKBps = totalUp,
            TotalActiveTcpConnections = connections.Count,
            EstablishedTcpConnections = connections.Count(c => c.State == nameof(TcpState.Established)),
            ListeningPortsCount = listeningPorts.Count,
            SuspiciousTcpThreshold = tcpThreshold,
            TopRemotePeers = topPeers,
            ActiveConnections = connections.Take(100).ToList(),
            ListeningPorts = listeningPorts,
            ListeningPortGroups = listeningPortGroups
        };
    }

    public async Task<List<DiscoveredLanDevice>> DiscoverLanDevicesAsync(
        ISet<string> monitoredHosts,
        CancellationToken ct = default)
    {
        var profile = GetActiveNetworkProfile();
        var arpMacMap = await ReadWindowsArpTableAsync(ct);

        var candidateIps = new HashSet<string>(arpMacMap.Keys);

        if (!string.IsNullOrWhiteSpace(profile.GatewayIp))
        {
            candidateIps.Add(profile.GatewayIp);
        }

        // Nếu máy đang ở mạng /24 phổ biến (ví dụ 192.168.1.x), quét nhanh 1..254 để tìm thiết bị thật còn lại.
        if (IPAddress.TryParse(profile.LocalIpAddress, out var localIp)
            && IPAddress.TryParse(profile.SubnetMask, out var mask)
            && mask.ToString() == "255.255.255.0")
        {
            var bytes = localIp.GetAddressBytes();
            for (var i = 1; i <= 254; i++)
            {
                candidateIps.Add($"{bytes[0]}.{bytes[1]}.{bytes[2]}.{i}");
            }
        }

        var discovered = new List<DiscoveredLanDevice>();
        var semaphore = new SemaphoreSlim(64);

        var tasks = candidateIps
            .Where(ip => !IsMulticastOrBroadcast(ip))
            .Select(async ip =>
            {
                await semaphore.WaitAsync(ct);
                try
                {
                    using var ping = new Ping();
                    var reply = await ping.SendPingAsync(ip, 350);
                    if (reply.Status != IPStatus.Success)
                    {
                        return null;
                    }

                    var hostName = await ResolveHostNameFastAsync(ip);
                    var mac = arpMacMap.TryGetValue(ip, out var foundMac) ? foundMac : "-";
                    var role = DetermineRoleHint(ip, profile, hostName);

                    return new DiscoveredLanDevice
                    {
                        IpAddress = ip,
                        Hostname = hostName,
                        MacAddress = mac,
                        RoleHint = role,
                        LatencyMs = reply.RoundtripTime,
                        AlreadyMonitored = monitoredHosts.Contains(ip)
                    };
                }
                catch
                {
                    return null;
                }
                finally
                {
                    semaphore.Release();
                }
            });

        var results = await Task.WhenAll(tasks);
        discovered = results
            .Where(r => r != null)
            .Select(r => r!)
            .OrderByDescending(d => d.IpAddress == profile.GatewayIp)
            .ThenBy(d => ParseLastOctet(d.IpAddress))
            .ToList();

        return discovered;
    }

    public Task<Dictionary<string, string>> GetCurrentArpTableAsync(CancellationToken ct = default)
        => ReadWindowsArpTableAsync(ct);

    private static async Task<Dictionary<string, string>> ReadWindowsArpTableAsync(CancellationToken ct)
    {
        var map = new Dictionary<string, string>();
        try
        {
            using var process = new Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = "arp",
                    Arguments = "-a",
                    RedirectStandardOutput = true,
                    UseShellExecute = false,
                    CreateNoWindow = true
                }
            };

            process.Start();
            var output = await process.StandardOutput.ReadToEndAsync(ct);
            await process.WaitForExitAsync(ct);

            foreach (var line in output.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
            {
                var match = ArpLineRegex().Match(line);
                if (!match.Success)
                {
                    continue;
                }

                var ip = match.Groups[1].Value;
                var mac = match.Groups[2].Value.ToUpperInvariant();
                if (!IsMulticastOrBroadcast(ip) && mac != "FF-FF-FF-FF-FF-FF")
                {
                    map[ip] = mac;
                }
            }
        }
        catch
        {
            // Bỏ qua nếu không gọi được lệnh arp.
        }

        return map;
    }

    private static async Task<string> ResolveHostNameFastAsync(string ip)
    {
        try
        {
            var dnsTask = Dns.GetHostEntryAsync(ip);
            var completed = await Task.WhenAny(dnsTask, Task.Delay(250));
            if (completed == dnsTask)
            {
                var entry = await dnsTask;
                return entry.HostName;
            }
        }
        catch
        {
            // Không phải thiết bị nào cũng có Reverse DNS.
        }

        return string.Empty;
    }

    private static string DetermineRoleHint(string ip, ActiveNetworkProfile profile, string hostName)
    {
        if (ip == profile.GatewayIp) return "Gateway / Router chính";
        if (ip == profile.LocalIpAddress) return "Máy tính đang chạy giám sát";
        if (profile.DnsServers.Contains(ip)) return "DNS Server nội bộ";
        if (!string.IsNullOrEmpty(hostName)) return "Thiết bị / Máy trạm LAN";
        return "Thiết bị mạng LAN";
    }

    private static bool IsLoopbackAddress(string ip)
        => ip is "127.0.0.1" or "::1" or "0.0.0.0" or "::";

    private static bool IsMulticastOrBroadcast(string ip)
    {
        if (!IPAddress.TryParse(ip, out var addr) || addr.AddressFamily != AddressFamily.InterNetwork)
        {
            return true;
        }

        var b = addr.GetAddressBytes();
        return b[0] >= 224 || b[3] == 255 || b[3] == 0;
    }

    private static int ParseLastOctet(string ip)
    {
        var parts = ip.Split('.');
        return parts.Length == 4 && int.TryParse(parts[3], out var n) ? n : 999;
    }

    [GeneratedRegex(@"^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\s+(\S+)")]
    private static partial Regex ArpLineRegex();
}
