using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using SchoolNetMonitor.Web.Models;

namespace SchoolNetMonitor.Web.Services;

public partial class RealNetworkInspectorService
{
    private sealed record KnownPortMeta(
        string GroupKey,
        string ServiceName,
        string ShortTag,
        string DescriptionVi,
        string SecurityLevel,
        string SecurityAdviceVi,
        bool LikelyWeb,
        string? WebScheme = null);

    private sealed record PortProcessOwner(int Pid, string ProcessName);

    private readonly object _netstatCacheLock = new();
    private DateTime _netstatCacheTimeUtc = DateTime.MinValue;
    private Dictionary<int, PortProcessOwner> _netstatOwnersCache = new();

    private static readonly Dictionary<int, KnownPortMeta> KnownPortsCatalog = new()
    {
        // --- WEB, API & PROXY CỤC BỘ ---
        [80] = new("web-local", "HTTP Web Server", "HTTP", "Máy chủ web chuẩn HTTP (không mã hóa). Mở trực tiếp được trên trình duyệt.", "Lưu ý", "Nếu chạy nội bộ nhà trường nên bật HTTPS hoặc giới hạn tường lửa LAN.", true, "http"),
        [443] = new("web-local", "HTTPS Web Server", "HTTPS", "Máy chủ web mã hóa SSL/TLS chuẩn. Mở trực tiếp được trên trình duyệt.", "An toàn", "Kiểm tra chứng chỉ SSL hợp lệ tại mục Giám sát An ninh Định kỳ.", true, "https"),
        [3000] = new("web-local", "Dev Web Server (Node.js / React / Grafana)", "Web Dev", "Cổng phổ biến của ứng dụng web Node.js, React, Next.js hoặc Grafana cục bộ.", "Nội bộ", "Thường dùng khi lập trình; chỉ mở cục bộ khi không cần chia sẻ LAN.", true, "http"),
        [4200] = new("web-local", "Angular Dev Server", "Angular", "Máy chủ web phát triển ứng dụng Angular cục bộ.", "Nội bộ", "Chỉ nên dùng trong môi trường phát triển.", true, "http"),
        [5000] = new("web-local", "ASP.NET / Flask / Local Web API", "Web API", "Cổng web HTTP mặc định của ứng dụng ASP.NET Core, Python Flask hoặc dịch vụ API nội bộ.", "Nội bộ", "Kiểm tra tiến trình sở hữu nếu không chủ động chạy dịch vụ web.", true, "http"),
        [5001] = new("web-local", "ASP.NET Core HTTPS", "HTTPS", "Cổng web HTTPS mặc định của ứng dụng .NET cục bộ.", "An toàn", "Dịch vụ web mã hóa cục bộ.", true, "https"),
        [5150] = new("web-local", "SchoolNetMonitor Web (HTTP)", "SchoolNet HTTP", "Cổng giao diện HTTP của chính hệ thống giám sát SchoolNetMonitor đang chạy trên máy.", "An toàn", "Cổng vận hành chính của SchoolNetMonitor (tự động chuyển hướng sang HTTPS 7150).", true, "http"),
        [5173] = new("web-local", "Vite Dev Web Server", "Vite Web", "Máy chủ web phát triển frontend Vite/Vue/React cục bộ.", "Nội bộ", "Chỉ dùng khi lập trình.", true, "http"),
        [7150] = new("web-local", "SchoolNetMonitor Web (HTTPS)", "SchoolNet HTTPS", "Cổng giao diện HTTPS chính của hệ thống SchoolNetMonitor (Radzen.Blazor) bạn đang mở.", "An toàn", "Đây là giao diện web bảo mật của chính dự án SchoolNetMonitor.", true, "https"),
        [8000] = new("web-local", "Local HTTP Server (Python / Django / FastAPI)", "Web App", "Cổng web phổ biến cho máy chủ thử nghiệm hoặc ứng dụng web nội bộ.", "Nội bộ", "Kiểm tra xem có cần giới hạn chỉ 127.0.0.1 hay không.", true, "http"),
        [8080] = new("web-local", "HTTP Proxy / Web Quản trị dự phòng", "HTTP 8080", "Cổng máy chủ web phụ, Tomcat hoặc HTTP Proxy.", "Lưu ý", "Không mở công khai ra Internet nếu không có xác thực.", true, "http"),
        [8443] = new("web-local", "HTTPS Web Quản trị", "HTTPS 8443", "Cổng giao diện quản trị web mã hóa TLS/SSL.", "An toàn", "Đảm bảo có mật khẩu mạnh nếu mở trên LAN.", true, "https"),
        [8888] = new("web-local", "SchoolNet Forward Proxy (Phòng thi)", "Proxy HTTP", "Máy chủ HTTP/HTTPS Forward Proxy tích hợp của SchoolNetMonitor phục vụ kiểm soát phòng thi & ghi Squid Log.", "An toàn", "Chỉ bật khi cần giám sát phòng thi; quản lý trực tiếp tại trang Forward Proxy & Phòng thi.", true, "http"),
        [11434] = new("web-local", "Ollama Local AI API", "Ollama AI", "API HTTP cục bộ của máy chủ AI Ollama chạy mô hình ngôn ngữ (LLM) offline.", "Nội bộ", "Chỉ nên bind ở 127.0.0.1 để tránh máy khác trong LAN gọi ké GPU.", true, "http"),

        // --- HỆ THỐNG WINDOWS CỐT LÕI ---
        [135] = new("windows-core", "Windows RPC Endpoint Mapper (RpcSs)", "RPC", "Dịch vụ cốt lõi của Windows dùng để ánh xạ các lời gọi thủ tục từ xa (RPC) tới các cổng động (49152–65535). Không phải trang web.", "Lưu ý", "Bình thường trên Windows LAN, nhưng TUYỆT ĐỐI không mở port forwarding ra Internet.", false),
        [139] = new("windows-core", "NetBIOS Session Service (SMB cũ)", "NetBIOS", "Giao thức chia sẻ tệp và máy in đời cũ của Windows trong mạng nội bộ. Không mở được bằng trình duyệt web.", "Cảnh báo LAN", "Nên chặn ở tường lửa nếu máy không chia sẻ tệp với thiết bị cũ trong mạng.", false),
        [445] = new("windows-core", "Microsoft-DS / SMB File Sharing", "SMB", "Giao thức chia sẻ thư mục, ổ đĩa và máy in hiện đại của Windows trong LAN. Không phải máy chủ web.", "Cảnh báo LAN", "Rất nhạy cảm với mã độc tống tiền (ransomware) nếu lộ ra ngoài; luôn đảm bảo router/firewall chặn từ Internet.", false),
        [2869] = new("windows-core", "UPnP Device Host / ICSLAP", "UPnP", "Dịch vụ Universal Plug and Play của Windows giúp tự động phát hiện Router, Smart TV, máy in trong mạng LAN (trao đổi XML qua HTTP nội bộ, không có trang web người dùng).", "Nội bộ", "Bình thường trong mạng gia đình/trường học; có thể tắt dịch vụ UPNPHost nếu không dùng thiết bị UPnP.", false),
        [3389] = new("windows-core", "Windows Remote Desktop (RDP)", "RDP", "Dịch vụ điều khiển máy tính từ xa của Windows. Không phải trang web.", "Cảnh báo LAN", "Chỉ bật khi cần thiết và đặt mật khẩu mạnh / giới hạn IP.", false),
        [5040] = new("windows-core", "Windows Connected Devices Platform (CDPSvc)", "CDP", "Dịch vụ chia sẻ trải nghiệm liên thiết bị của Windows (Phone Link, Nearby Share, đồng bộ clipboard). Không phải trang web.", "An toàn", "Dịch vụ mặc định an toàn của Windows 10/11.", false),
        [5357] = new("windows-core", "Web Services for Devices (WSDAPI)", "WSD", "Giao thức khám phá máy in/máy quét mạng của Windows trên nền HTTP nội bộ (trả lỗi 404/503 khi mở bằng trình duyệt).", "Nội bộ", "Dịch vụ mặc định của Windows khi kết nối mạng LAN.", false),
        [5985] = new("windows-core", "Windows Remote Management (WinRM HTTP)", "WinRM", "Cổng quản trị PowerShell từ xa của Windows.", "Lưu ý", "Chỉ nên mở trong mạng quản trị tin cậy.", false),
        [7680] = new("windows-core", "Windows Update Delivery Optimization (DoSvc)", "WinUpdate P2P", "Cơ chế tải/chia sẻ ngang hàng (P2P) bản cập nhật Windows & Microsoft Store giữa các máy cùng LAN để tiết kiệm băng thông. Không phải trang web.", "An toàn", "Hoạt động bình thường của Windows 10/11; có thể tắt trong Settings → Windows Update → Delivery Optimization nếu không cần.", false),

        // --- ASUS ROG / PHẦN MỀM HÃNG PHẦN CỨNG ---
        [1042] = new("asus-hardware", "Dịch vụ Nền Phần cứng / ASUS IPC", "ASUS IPC", "Cổng giao tiếp nội bộ (IPC) thường gặp trên máy ASUS ROG / phần mềm điều khiển hệ thống nền. Không mở ra trang web.", "Nội bộ", "An toàn nếu chỉ lắng nghe ở 127.0.0.1.", false),
        [4709] = new("asus-hardware", "Dịch vụ Nền Hệ thống / ASUS Helper", "Helper IPC", "Cổng giao tiếp tiến trình cục bộ của dịch vụ điều khiển phần cứng/ứng dụng nền. Không phải trang web.", "Nội bộ", "Kiểm tra tên tiến trình thực tế ngay trong hộp thoại này để xác nhận ứng dụng sở hữu.", false),
        [9012] = new("asus-hardware", "ASUS ROG / Dịch vụ Quản lý Nội bộ", "Service IPC", "Cổng giao tiếp nội bộ của dịch vụ nền (thường gặp với ASUS Armoury Crate / agent quản lý). Không phải web duyệt công khai.", "Nội bộ", "Bình thường nếu bind cục bộ 127.0.0.1.", false),
        [9013] = new("asus-hardware", "ASUS ROG / Dịch vụ Quản lý Nội bộ", "Service IPC", "Cổng cặp đi kèm cổng 9012 dùng cho giao tiếp nội bộ giữa giao diện và dịch vụ nền.", "Nội bộ", "Bình thường nếu bind cục bộ 127.0.0.1.", false),
        [13030] = new("asus-hardware", "ASUS Aura SDK / Armoury Crate", "ASUS Aura", "Cổng IPC cục bộ của ASUS Armoury Crate / LightingService dùng để điều khiển đèn LED RGB Aura Sync và cấu hình quạt/hiệu năng laptop ROG. Không phải trang web.", "An toàn", "Dịch vụ chính hãng đi kèm laptop ASUS ROG; thường chỉ chạy cục bộ 127.0.0.1.", false),
        [13031] = new("asus-hardware", "ASUS Aura SDK / Armoury Crate", "ASUS Aura", "Cổng IPC bổ trợ cho ASUS Aura Sync & ROG Live Service (cùng cụm 13030–13032).", "An toàn", "Thuộc cụm cổng nội bộ của ASUS Armoury Crate.", false),
        [13032] = new("asus-hardware", "ASUS Aura SDK / Armoury Crate", "ASUS Aura", "Cổng IPC bổ trợ cho ASUS Aura Sync & điều khiển thiết bị ngoại vi (cùng cụm 13030–13032).", "An toàn", "Thuộc cụm cổng nội bộ của ASUS Armoury Crate.", false),
        [22112] = new("asus-hardware", "Dịch vụ Bản quyền / Phần mềm Hãng (IPC)", "App IPC", "Thường dùng cho dịch vụ kiểm tra bản quyền phần mềm hoặc thành phần nền của hãng (ASUS/Sage). Không phải trang web.", "Nội bộ", "Xem tên tiến trình đang giữ cổng để biết chính xác phần mềm nào mở.", false),
        [24830] = new("asus-hardware", "Dịch vụ Nền Phần cứng / Ứng dụng (IPC)", "App IPC", "Cổng giao tiếp cục bộ giữa ứng dụng giao diện và dịch vụ nền trên Windows (thường thấy trên hệ sinh thái ASUS/tiện ích hệ thống).", "Nội bộ", "An toàn nếu chỉ mở ở 127.0.0.1.", false),

        // --- CÔNG CỤ LẬP TRÌNH, MOBILE, DATABASE & GAME ---
        [22] = new("dev-game-db", "SSH Server (OpenSSH)", "SSH", "Giao thức truy cập dòng lệnh mã hóa từ xa. Không mở được bằng trình duyệt web.", "Lưu ý", "Chỉ bật khi cần quản trị từ xa và dùng khóa SSH / mật khẩu mạnh.", false),
        [1433] = new("dev-game-db", "Microsoft SQL Server", "MSSQL", "Cổng kết nối cơ sở dữ liệu SQL Server. Không phải trang web.", "Lưu ý", "Chỉ nên mở cục bộ hoặc giới hạn IP phòng máy.", false),
        [3306] = new("dev-game-db", "MySQL / MariaDB Database", "MySQL", "Cổng kết nối cơ sở dữ liệu MySQL/MariaDB. Không phải trang web.", "Lưu ý", "Không mở công khai ra Internet.", false),
        [5037] = new("dev-game-db", "Android Debug Bridge (ADB Server)", "Android ADB", "Cổng mặc định cục bộ của dịch vụ adb.exe dùng để kết nối máy tính với điện thoại Android / máy ảo Android Studio. Không phải trang web.", "An toàn", "Hoạt động bình thường nếu bạn cài Android Studio, công cụ kết nối điện thoại hoặc giả lập.", false),
        [5432] = new("dev-game-db", "PostgreSQL Database", "PostgreSQL", "Cổng cơ sở dữ liệu PostgreSQL. Không phải trang web.", "Lưu ý", "Giới hạn lắng nghe ở localhost nếu chỉ phát triển cục bộ.", false),
        [6379] = new("dev-game-db", "Redis In-Memory Store", "Redis", "Cổng bộ nhớ đệm Redis. Không phải trang web.", "Lưu ý", "Luôn đặt mật khẩu hoặc chỉ bind 127.0.0.1.", false),
        [7778] = new("dev-game-db", "Game Server / Ứng dụng Nền (Unreal / Service)", "Game / App", "Thường dùng cho máy chủ phụ của game (Unreal Engine) hoặc cổng dịch vụ nội bộ của ứng dụng cài trên máy.", "Nội bộ", "Kiểm tra tên tiến trình thực tế hoặc bấm nút Kiểm tra Web ngay bên dưới.", false),
        [27015] = new("dev-game-db", "Steam Client / Source Game Server", "Steam", "Cổng chuẩn của nền tảng Steam / máy chủ game Source Engine (CS2, Dota, TF2) phục vụ đồng bộ kết nối & RCON. Không phải trang web.", "An toàn", "Bình thường khi máy cài và mở ứng dụng Steam.", false),
        [27017] = new("dev-game-db", "MongoDB Database", "MongoDB", "Cổng cơ sở dữ liệu NoSQL MongoDB. Không phải trang web.", "Lưu ý", "Chỉ mở cục bộ khi lập trình.", false)
    };

    private List<ListeningPortGroup> BuildListeningPortGroups(IPEndPoint[] listeners)
    {
        if (listeners == null || listeners.Length == 0)
        {
            return new List<ListeningPortGroup>();
        }

        var owners = GetCachedWindowsPortOwners();
        var groupedByPort = listeners
            .GroupBy(ep => ep.Port)
            .OrderBy(g => g.Key)
            .ToList();

        var portInfos = new List<ListeningPortInfo>(groupedByPort.Count);

        foreach (var g in groupedByPort)
        {
            var port = g.Key;
            var bindAddresses = g.Select(x => x.Address.ToString()).Distinct().OrderBy(x => x).ToList();
            var isExposed = g.Any(x => !IPAddress.IsLoopback(x.Address));
            var bindScope = isExposed
                ? (bindAddresses.Any(a => a is "0.0.0.0" or "::")
                    ? "Toàn mạng LAN (0.0.0.0 / ::)"
                    : $"Giao diện LAN ({string.Join(", ", bindAddresses.Take(2))})")
                : "Chỉ cục bộ (127.0.0.1 / ::1)";

            owners.TryGetValue(port, out var owner);
            var procName = owner?.ProcessName ?? string.Empty;
            var pid = owner?.Pid;

            var info = ClassifyListeningPort(port, bindAddresses, bindScope, isExposed, pid, procName);
            portInfos.Add(info);
        }

        // Group ports that belong together
        var groupDefs = new Dictionary<string, (string Title, string Icon, string Accent, string Summary, int Order)>
        {
            ["web-local"] = ("Web, API & Proxy Cục bộ", "language", "teal",
                "Các cổng chạy máy chủ Web hoặc HTTP/HTTPS Proxy trên máy (như SchoolNetMonitor :5150 / :7150, Forward Proxy :8888, Ollama AI...).", 1),
            ["windows-core"] = ("Hệ thống Windows Cốt lõi (RPC / SMB / UPnP / Update)", "desktop_windows", "coral",
                "Các dịch vụ mặc định của Windows phục vụ chia sẻ tệp LAN (139/445), ánh xạ RPC (135), tìm thiết bị UPnP (2869) và Windows Update (7680).", 2),
            ["asus-hardware"] = ("Phần mềm Hãng & Điều khiển Phần cứng (ASUS ROG / Armoury Crate)", "memory", "violet",
                "Các cổng giao tiếp nội bộ (IPC) của cụm ASUS Armoury Crate, Aura Sync RGB (13030–13032) và tiện ích nền đi kèm máy tính.", 3),
            ["dev-game-db"] = ("Công cụ Lập trình, Mobile (ADB), Cơ sở dữ liệu & Game", "terminal", "cyan",
                "Cổng của công cụ phát triển, kết nối điện thoại Android ADB (5037), Steam (27015), cơ sở dữ liệu hoặc dịch vụ lập trình trên máy.", 4),
            ["app-registered"] = ("Ứng dụng & Dịch vụ Nền Khác (Cổng đăng ký 1024–49151)", "apps", "violet",
                "Các cổng do phần mềm cài thêm trên máy tự đăng ký (hiển thị kèm tên tiến trình Windows đang giữ cổng).", 5),
            ["ephemeral-rpc"] = ("Dải Cổng Động Windows / RPC Ephemeral (49152–65535)", "dynamic_feed", "muted",
                "Các cổng tạm do Windows cấp phát ngẫu nhiên mỗi lần khởi động (cho svchost, services, lsass, trình duyệt, IDE...). Gộp gọn để dễ theo dõi.", 6)
        };

        var result = new List<ListeningPortGroup>();
        foreach (var grp in portInfos.GroupBy(p => p.GroupKey))
        {
            if (!groupDefs.TryGetValue(grp.Key, out var meta))
            {
                meta = ("Nhóm Cổng Khác", "lan", "muted", "Các cổng TCP đang lắng nghe khác.", 99);
            }

            result.Add(new ListeningPortGroup
            {
                GroupKey = grp.Key,
                Title = meta.Title,
                Icon = meta.Icon,
                AccentClass = meta.Accent,
                SummaryVi = meta.Summary,
                SortOrder = meta.Order,
                Ports = grp.OrderBy(p => p.Port).ToList()
            });
        }

        return result.OrderBy(g => g.SortOrder).ToList();
    }

    private static ListeningPortInfo ClassifyListeningPort(
        int port,
        List<string> bindAddresses,
        string bindScope,
        bool isExposed,
        int? pid,
        string procName)
    {
        if (KnownPortsCatalog.TryGetValue(port, out var known))
        {
            var secLevel = known.SecurityLevel;
            if (isExposed && port is 135 or 139 or 445 or 3389)
            {
                secLevel = "Cảnh báo LAN";
            }

            return new ListeningPortInfo
            {
                Port = port,
                BindAddresses = bindAddresses,
                BindScope = bindScope,
                IsExposedToLan = isExposed,
                ProcessId = pid,
                ProcessName = procName,
                GroupKey = known.GroupKey,
                ServiceName = known.ServiceName,
                ShortTag = known.ShortTag,
                DescriptionVi = known.DescriptionVi,
                SecurityLevel = secLevel,
                SecurityAdviceVi = known.SecurityAdviceVi,
                LikelyWebService = known.LikelyWeb,
                SuggestedWebUrl = known.LikelyWeb && !string.IsNullOrEmpty(known.WebScheme)
                    ? $"{known.WebScheme}://localhost:{port}"
                    : null
            };
        }

        // Dynamic classification by real owning process name when port is not hardcoded
        var lowerProc = procName.ToLowerInvariant();
        if (lowerProc.Contains("schoolnetmonitor") || lowerProc.Contains("iisexpress") || lowerProc.Contains("nginx") || lowerProc.Contains("httpd") || lowerProc.Contains("ollama"))
        {
            return new ListeningPortInfo
            {
                Port = port,
                BindAddresses = bindAddresses,
                BindScope = bindScope,
                IsExposedToLan = isExposed,
                ProcessId = pid,
                ProcessName = procName,
                GroupKey = "web-local",
                ServiceName = $"Dịch vụ Web cục bộ ({procName})",
                ShortTag = procName,
                DescriptionVi = $"Cổng đang được tiến trình web/API '{procName}' giữ để lắng nghe kết nối.",
                SecurityLevel = isExposed ? "Lưu ý" : "Nội bộ",
                SecurityAdviceVi = "Bạn có thể bấm nút kiểm tra HTTP/HTTPS bên dưới để mở giao diện web nếu có.",
                LikelyWebService = true,
                SuggestedWebUrl = $"http://localhost:{port}"
            };
        }

        if (lowerProc.Contains("asus") || lowerProc.Contains("armoury") || lowerProc.Contains("aura") || lowerProc.Contains("lighting") || lowerProc.Contains("rog") || lowerProc.Contains("acpower"))
        {
            return new ListeningPortInfo
            {
                Port = port,
                BindAddresses = bindAddresses,
                BindScope = bindScope,
                IsExposedToLan = isExposed,
                ProcessId = pid,
                ProcessName = procName,
                GroupKey = "asus-hardware",
                ServiceName = $"ASUS ROG / Armoury Crate ({procName})",
                ShortTag = "ASUS IPC",
                DescriptionVi = $"Cổng giao tiếp nội bộ (IPC) do tiến trình '{procName}' của ASUS mở để điều khiển phần cứng / đèn RGB / hiệu năng máy. Không phải trang web.",
                SecurityLevel = isExposed ? "Lưu ý" : "An toàn",
                SecurityAdviceVi = "Bình thường trên máy tính ASUS; chỉ cần đảm bảo không mở port forwarding ra ngoài Internet.",
                LikelyWebService = false
            };
        }

        if (lowerProc.Contains("adb") || lowerProc.Contains("steam") || lowerProc.Contains("devenv") || lowerProc.Contains("servicehub")
            || lowerProc.Contains("code") || lowerProc.Contains("node") || lowerProc.Contains("python") || lowerProc.Contains("java")
            || lowerProc.Contains("docker") || lowerProc.Contains("sql") || lowerProc.Contains("postgres") || lowerProc.Contains("redis"))
        {
            return new ListeningPortInfo
            {
                Port = port,
                BindAddresses = bindAddresses,
                BindScope = bindScope,
                IsExposedToLan = isExposed,
                ProcessId = pid,
                ProcessName = procName,
                GroupKey = "dev-game-db",
                ServiceName = $"Công cụ / Ứng dụng ({procName})",
                ShortTag = procName,
                DescriptionVi = $"Cổng đang được tiến trình '{procName}' mở để giao tiếp nội bộ hoặc chạy dịch vụ phát triển/game. Có thể bấm kiểm tra Web nếu đây là dev server.",
                SecurityLevel = isExposed ? "Lưu ý" : "Nội bộ",
                SecurityAdviceVi = "An toàn khi lắng nghe nội bộ 127.0.0.1.",
                LikelyWebService = lowerProc.Contains("node") || lowerProc.Contains("python") || lowerProc.Contains("java")
            };
        }

        // High dynamic/ephemeral range (IANA & Windows Vista+: 49152–65535)
        if (port >= 49152)
        {
            var procLabel = string.IsNullOrWhiteSpace(procName) ? "Windows RPC / tiến trình hệ thống" : procName;
            return new ListeningPortInfo
            {
                Port = port,
                BindAddresses = bindAddresses,
                BindScope = bindScope,
                IsExposedToLan = isExposed,
                ProcessId = pid,
                ProcessName = procName,
                GroupKey = "ephemeral-rpc",
                ServiceName = string.IsNullOrWhiteSpace(procName) ? "Windows Dynamic RPC / Ephemeral Port" : $"Cổng động Windows ({procName})",
                ShortTag = string.IsNullOrWhiteSpace(procName) ? "RPC Động" : procName,
                DescriptionVi = $"Thuộc dải cổng động chuẩn IANA/Windows (49152–65535), được cấp phát tự động cho '{procLabel}' (thường qua RPC Endpoint Mapper cổng 135 hoặc IPC nội bộ). Không có trang web cố định.",
                SecurityLevel = "An toàn",
                SecurityAdviceVi = "Hoạt động hoàn toàn bình thường của Windows 10/11; tường lửa Windows mặc định đã chặn truy cập trái phép từ ngoài Internet.",
                LikelyWebService = false
            };
        }

        // Registered user port (1024–49151)
        var regOwner = string.IsNullOrWhiteSpace(procName) ? "ứng dụng nền trên máy" : $"tiến trình '{procName}'";
        return new ListeningPortInfo
        {
            Port = port,
            BindAddresses = bindAddresses,
            BindScope = bindScope,
            IsExposedToLan = isExposed,
            ProcessId = pid,
            ProcessName = procName,
            GroupKey = "app-registered",
            ServiceName = string.IsNullOrWhiteSpace(procName) ? $"Cổng Ứng dụng Đăng ký (:{port})" : $"Dịch vụ của {procName}",
            ShortTag = string.IsNullOrWhiteSpace(procName) ? "App IPC" : procName,
            DescriptionVi = $"Cổng thuộc dải đăng ký (1024–49151), hiện đang được {regOwner} mở lắng nghe ({bindScope}). Đa số là giao tiếp IPC nội bộ; bấm nút kiểm tra bên dưới nếu muốn xác minh xem có giao diện Web không.",
            SecurityLevel = isExposed ? "Lưu ý" : "Nội bộ",
            SecurityAdviceVi = isExposed
                ? "Cổng đang lắng nghe trên toàn mạng LAN (0.0.0.0). Hãy kiểm tra tiến trình sở hữu xem có thật sự cần chia sẻ trong LAN hay không."
                : "Chỉ lắng nghe cục bộ (127.0.0.1), các máy khác trong Wi-Fi/LAN không thể truy cập.",
            LikelyWebService = false
        };
    }

    private Dictionary<int, PortProcessOwner> GetCachedWindowsPortOwners()
    {
        lock (_netstatCacheLock)
        {
            if ((DateTime.UtcNow - _netstatCacheTimeUtc).TotalSeconds < 45 && _netstatOwnersCache.Count > 0)
            {
                return _netstatOwnersCache;
            }
        }

        var map = new Dictionary<int, PortProcessOwner>();
        if (!OperatingSystem.IsWindows())
        {
            return map;
        }

        try
        {
            var psi = new ProcessStartInfo("netstat", "-ano -p TCP")
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };

            using var proc = Process.Start(psi);
            if (proc == null) return map;

            var output = proc.StandardOutput.ReadToEnd();
            proc.WaitForExit(2000);

            var pidNameCache = new Dictionary<int, string>();
            foreach (var rawLine in output.Split('\n'))
            {
                var line = rawLine.Trim();
                if (!line.StartsWith("TCP", StringComparison.OrdinalIgnoreCase)
                    || !line.Contains("LISTENING", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                var parts = Regex.Split(line, @"\s+");
                if (parts.Length < 5) continue;

                var localEp = parts[1];
                var colonIdx = localEp.LastIndexOf(':');
                if (colonIdx <= 0) continue;

                if (!int.TryParse(localEp[(colonIdx + 1)..], out var port)) continue;
                if (!int.TryParse(parts[^1], out var pid) || pid <= 0) continue;
                if (map.ContainsKey(port)) continue;

                if (!pidNameCache.TryGetValue(pid, out var name))
                {
                    try
                    {
                        using var target = Process.GetProcessById(pid);
                        name = target.ProcessName;
                    }
                    catch
                    {
                        name = pid == 4 ? "System" : $"PID {pid}";
                    }
                    pidNameCache[pid] = name;
                }

                map[port] = new PortProcessOwner(pid, name);
            }
        }
        catch
        {
            // Bỏ qua an toàn nếu môi trường hạn chế gọi netstat.
        }

        lock (_netstatCacheLock)
        {
            _netstatOwnersCache = map;
            _netstatCacheTimeUtc = DateTime.UtcNow;
        }

        return map;
    }
}
