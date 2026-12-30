using System.Text.Json;
using SchoolNetMonitor.Web.Models;

namespace SchoolNetMonitor.Web.Services;

public class MaintenanceWindowService
{
    private const int MaxStoredWindows = 100;
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    private readonly string _filePath;
    private readonly object _fileLock = new();

    public MaintenanceWindowService(IWebHostEnvironment env)
    {
        var appDataDir = Path.Combine(env.ContentRootPath, "App_Data");
        Directory.CreateDirectory(appDataDir);
        _filePath = Path.Combine(appDataDir, "maintenance-windows.json");

        var legacyPath = Path.Combine(env.ContentRootPath, "maintenance-windows.json");
        if (!File.Exists(_filePath) && File.Exists(legacyPath))
        {
            try { File.Move(legacyPath, _filePath); } catch { }
        }

        if (!File.Exists(_filePath))
        {
            SaveAll(new List<MaintenanceWindow>());
        }
    }

    public List<MaintenanceWindow> GetAllWindows()
    {
        lock (_fileLock)
        {
            if (!File.Exists(_filePath))
            {
                return new List<MaintenanceWindow>();
            }

            try
            {
                var json = File.ReadAllText(_filePath);
                return JsonSerializer.Deserialize<List<MaintenanceWindow>>(json) ?? new List<MaintenanceWindow>();
            }
            catch
            {
                return new List<MaintenanceWindow>();
            }
        }
    }

    public List<MaintenanceWindow> GetActiveWindows(DateTime? utcNow = null)
    {
        var now = utcNow ?? DateTime.UtcNow;
        return GetAllWindows()
            .Where(w => w.IsActiveAt(now))
            .OrderBy(w => w.EndAtUtc)
            .ToList();
    }

    public bool IsAllNetworkUnderMaintenance(DateTime? utcNow = null)
    {
        var now = utcNow ?? DateTime.UtcNow;
        return GetActiveWindows(now).Any(w => string.Equals(w.ScopeType, "All", StringComparison.OrdinalIgnoreCase));
    }

    public bool IsNodeUnderMaintenance(NetworkNode node, DateTime utcNow, out MaintenanceWindow? matchedWindow)
    {
        foreach (var w in GetActiveWindows(utcNow))
        {
            if (string.Equals(w.ScopeType, "All", StringComparison.OrdinalIgnoreCase)
                || (string.Equals(w.ScopeType, "Zone", StringComparison.OrdinalIgnoreCase) && w.TargetZoneId == node.ZoneId)
                || (string.Equals(w.ScopeType, "Node", StringComparison.OrdinalIgnoreCase) && w.TargetNodeId == node.Id))
            {
                matchedWindow = w;
                return true;
            }
        }

        matchedWindow = null;
        return false;
    }

    public (bool Success, string Message) AddWindow(
        string title,
        string scopeType,
        int? targetZoneId,
        int? targetNodeId,
        string targetDisplayName,
        DateTime startAtUtc,
        DateTime endAtUtc,
        string reason)
    {
        var cleanTitle = string.IsNullOrWhiteSpace(title) ? $"Bảo trì {targetDisplayName}" : title.Trim();
        if (cleanTitle.Length < 3)
        {
            return (false, "Tên lịch bảo trì phải có ít nhất 3 ký tự để hiển thị rõ ràng trên SOC.");
        }
        if (endAtUtc <= startAtUtc)
        {
            return (false, "Thời gian kết thúc bảo trì phải lớn hơn thời gian bắt đầu.");
        }

        if ((endAtUtc - startAtUtc).TotalDays > 30)
        {
            return (false, "Cửa sổ bảo trì không nên vượt quá 30 ngày liên tục.");
        }

        var normalizedScope = scopeType switch
        {
            "All" => "All",
            "Zone" => "Zone",
            _ => "Node"
        };

        var win = new MaintenanceWindow
        {
            Title = cleanTitle,
            ScopeType = normalizedScope,
            TargetZoneId = normalizedScope == "Zone" ? targetZoneId : null,
            TargetNodeId = normalizedScope == "Node" ? targetNodeId : null,
            TargetDisplayName = string.IsNullOrWhiteSpace(targetDisplayName) ? "Toàn mạng" : targetDisplayName.Trim(),
            StartAtUtc = startAtUtc,
            EndAtUtc = endAtUtc,
            StartAtVn = VietnamTimeHelper.Format(startAtUtc, "dd/MM/yyyy HH:mm"),
            EndAtVn = VietnamTimeHelper.Format(endAtUtc, "dd/MM/yyyy HH:mm"),
            Reason = (reason ?? string.Empty).Trim(),
            CreatedAtVn = VietnamTimeHelper.Format(DateTime.UtcNow)
        };

        lock (_fileLock)
        {
            var list = GetAllWindows();
            list.Insert(0, win);
            if (list.Count > MaxStoredWindows)
            {
                list = list.Take(MaxStoredWindows).ToList();
            }
            SaveAllInternal(list);
        }

        return (true, $"Đã tạo lịch bảo trì '{win.Title}' ({win.StartAtVn} → {win.EndAtVn}).");
    }

    public bool EndWindowNow(string id)
    {
        lock (_fileLock)
        {
            var list = GetAllWindows();
            var target = list.FirstOrDefault(w => w.Id == id);
            if (target == null)
            {
                return false;
            }

            var nowUtc = DateTime.UtcNow.AddSeconds(-1);
            target.EndAtUtc = nowUtc;
            target.EndAtVn = VietnamTimeHelper.Format(nowUtc, "dd/MM/yyyy HH:mm") + " (Kết thúc sớm)";
            SaveAllInternal(list);
            return true;
        }
    }

    public bool DeleteWindow(string id)
    {
        lock (_fileLock)
        {
            var list = GetAllWindows();
            var removed = list.RemoveAll(w => w.Id == id);
            if (removed > 0)
            {
                SaveAllInternal(list);
                return true;
            }
            return false;
        }
    }

    private void SaveAll(List<MaintenanceWindow> windows)
    {
        lock (_fileLock)
        {
            SaveAllInternal(windows);
        }
    }

    private void SaveAllInternal(List<MaintenanceWindow> windows)
    {
        var json = JsonSerializer.Serialize(windows, JsonOptions);
        File.WriteAllText(_filePath, json);
    }
}
