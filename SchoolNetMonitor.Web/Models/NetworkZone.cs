namespace SchoolNetMonitor.Web.Models;

public class NetworkZone
{
    public int Id { get; set; }
    public string Code { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string SubnetCidr { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;

    public ICollection<NetworkNode> Nodes { get; set; } = new List<NetworkNode>();
}
