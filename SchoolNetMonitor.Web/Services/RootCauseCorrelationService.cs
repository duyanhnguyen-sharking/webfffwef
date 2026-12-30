using SchoolNetMonitor.Web.Models;

namespace SchoolNetMonitor.Web.Services;

public class RootCauseCorrelationResult
{
    public int RawOfflineCount { get; set; }
    public int SuppressedNoiseCount { get; set; }
    public HashSet<int> RootOfflineNodeIds { get; } = new();
    public Dictionary<int, List<NetworkNode>> ImpactedChildrenByRootId { get; } = new();
}

public class RootCauseCorrelationService
{
    /// <summary>
    /// Phân tích cây phụ thuộc cha–con để tìm thiết bị lỗi gốc và loại bỏ cảnh báo nhiễu từ các nút con.
    /// </summary>
    public RootCauseCorrelationResult CorrelateOfflineNodes(IReadOnlyList<NetworkNode> allNodes)
    {
        var result = new RootCauseCorrelationResult();
        var nodeMap = allNodes.ToDictionary(n => n.Id);
        var offlineNodes = allNodes.Where(n => n.Status == NodeStatus.Offline).ToList();

        result.RawOfflineCount = offlineNodes.Count;
        if (offlineNodes.Count == 0)
        {
            return result;
        }

        foreach (var node in offlineNodes)
        {
            var rootAncestor = FindHighestOfflineAncestor(node, nodeMap);

            if (rootAncestor.Id == node.Id)
            {
                result.RootOfflineNodeIds.Add(node.Id);
                if (!result.ImpactedChildrenByRootId.ContainsKey(node.Id))
                {
                    result.ImpactedChildrenByRootId[node.Id] = new List<NetworkNode>();
                }
            }
            else
            {
                result.SuppressedNoiseCount++;
                result.RootOfflineNodeIds.Add(rootAncestor.Id);
                if (!result.ImpactedChildrenByRootId.TryGetValue(rootAncestor.Id, out var list))
                {
                    list = new List<NetworkNode>();
                    result.ImpactedChildrenByRootId[rootAncestor.Id] = list;
                }
                list.Add(node);
            }
        }

        return result;
    }

    private static NetworkNode FindHighestOfflineAncestor(
        NetworkNode node,
        IReadOnlyDictionary<int, NetworkNode> nodeMap)
    {
        var current = node;
        var visited = new HashSet<int> { current.Id };

        while (current.ParentNodeId.HasValue
               && nodeMap.TryGetValue(current.ParentNodeId.Value, out var parent)
               && visited.Add(parent.Id)
               && parent.Status == NodeStatus.Offline)
        {
            current = parent;
        }

        return current;
    }
}
