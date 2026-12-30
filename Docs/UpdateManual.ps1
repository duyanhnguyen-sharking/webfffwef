# =====================================================================
# Docs\UpdateManual.ps1 — Bộ cập nhật Tài liệu Sống (Living Manual v3.0)
# Cập nhật Huong_Dan_Su_Dung_SchoolNetMonitor.docx khớp 100% Web v3.0
# đồng thời bảo toàn nguyên vẹn 5 ảnh chụp màn hình & định dạng gốc.
# =====================================================================
$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
Add-Type -AssemblyName System.Xml.Linq

$docxPath = Join-Path (Split-Path -Parent $PSScriptRoot) "Huong_Dan_Su_Dung_SchoolNetMonitor.docx"
$ns = [System.Xml.Linq.XNamespace]"http://schemas.openxmlformats.org/wordprocessingml/2006/main"

function New-Run([string]$text, [bool]$bold = $false, [string]$color = "1E293B", [int]$sz = 21, [bool]$italic = $false) {
    $rPr = New-Object System.Xml.Linq.XElement($ns.GetName("rPr"),
        (New-Object System.Xml.Linq.XElement($ns.GetName("rFonts"),
            (New-Object System.Xml.Linq.XAttribute($ns.GetName("ascii"), "Segoe UI")),
            (New-Object System.Xml.Linq.XAttribute($ns.GetName("hAnsi"), "Segoe UI")),
            (New-Object System.Xml.Linq.XAttribute($ns.GetName("cs"), "Segoe UI"))
        )),
        (New-Object System.Xml.Linq.XElement($ns.GetName("color"), (New-Object System.Xml.Linq.XAttribute($ns.GetName("val"), $color)))),
        (New-Object System.Xml.Linq.XElement($ns.GetName("sz"), (New-Object System.Xml.Linq.XAttribute($ns.GetName("val"), $sz)))),
        (New-Object System.Xml.Linq.XElement($ns.GetName("szCs"), (New-Object System.Xml.Linq.XAttribute($ns.GetName("val"), $sz))))
    )
    if ($bold) { $rPr.AddFirst((New-Object System.Xml.Linq.XElement($ns.GetName("b")))) }
    if ($italic) { $rPr.Add((New-Object System.Xml.Linq.XElement($ns.GetName("i")))) }

    $t = New-Object System.Xml.Linq.XElement($ns.GetName("t"), $text)
    if ($text.StartsWith(" ") -or $text.EndsWith(" ")) {
        $t.SetAttributeValue([System.Xml.Linq.XNamespace]::Xml + "space", "preserve")
    }
    return New-Object System.Xml.Linq.XElement($ns.GetName("r"), $rPr, $t)
}

function New-Heading2([string]$title) {
    return New-Object System.Xml.Linq.XElement($ns.GetName("p"),
        (New-Object System.Xml.Linq.XElement($ns.GetName("pPr"),
            (New-Object System.Xml.Linq.XElement($ns.GetName("pStyle"), (New-Object System.Xml.Linq.XAttribute($ns.GetName("val"), "Heading2"))))
        )),
        (New-Run $title $true "0F766E" 26)
    )
}

function New-BodyPara([string]$text) {
    return New-Object System.Xml.Linq.XElement($ns.GetName("p"),
        (New-Object System.Xml.Linq.XElement($ns.GetName("pPr"),
            (New-Object System.Xml.Linq.XElement($ns.GetName("spacing"),
                (New-Object System.Xml.Linq.XAttribute($ns.GetName("before"), "40")),
                (New-Object System.Xml.Linq.XAttribute($ns.GetName("after"), "110")),
                (New-Object System.Xml.Linq.XAttribute($ns.GetName("line"), "310")),
                (New-Object System.Xml.Linq.XAttribute($ns.GetName("lineRule"), "auto"))
            ))
        )),
        (New-Run $text $false "1E293B" 21)
    )
}

function New-ListPara([int]$numId, [string]$leadBold, [string]$leadColor, [string]$bodyText) {
    return New-Object System.Xml.Linq.XElement($ns.GetName("p"),
        (New-Object System.Xml.Linq.XElement($ns.GetName("pPr"),
            (New-Object System.Xml.Linq.XElement($ns.GetName("numPr"),
                (New-Object System.Xml.Linq.XElement($ns.GetName("ilvl"), (New-Object System.Xml.Linq.XAttribute($ns.GetName("val"), "0")))),
                (New-Object System.Xml.Linq.XElement($ns.GetName("numId"), (New-Object System.Xml.Linq.XAttribute($ns.GetName("val"), $numId.ToString()))))
            )),
            (New-Object System.Xml.Linq.XElement($ns.GetName("spacing"),
                (New-Object System.Xml.Linq.XAttribute($ns.GetName("before"), "30")),
                (New-Object System.Xml.Linq.XAttribute($ns.GetName("after"), "85")),
                (New-Object System.Xml.Linq.XAttribute($ns.GetName("line"), "310")),
                (New-Object System.Xml.Linq.XAttribute($ns.GetName("lineRule"), "auto"))
            ))
        )),
        (New-Run $leadBold $true $leadColor 21),
        (New-Run $bodyText $false "1E293B" 21)
    )
}

function New-PracticeBox([string]$boxTitle, [string]$scenario, [string[]]$steps, [string]$expectedResult, [string]$tip = "") {
    $tc = New-Object System.Xml.Linq.XElement($ns.GetName("tc"),
        (New-Object System.Xml.Linq.XElement($ns.GetName("tcPr"),
            (New-Object System.Xml.Linq.XElement($ns.GetName("tcW"),
                (New-Object System.Xml.Linq.XAttribute($ns.GetName("w"), "9638")),
                (New-Object System.Xml.Linq.XAttribute($ns.GetName("type"), "dxa"))
            )),
            (New-Object System.Xml.Linq.XElement($ns.GetName("shd"),
                (New-Object System.Xml.Linq.XAttribute($ns.GetName("val"), "clear")),
                (New-Object System.Xml.Linq.XAttribute($ns.GetName("color"), "auto")),
                (New-Object System.Xml.Linq.XAttribute($ns.GetName("fill"), "F0FDFA"))
            ))
        ))
    )

    $pTitle = New-Object System.Xml.Linq.XElement($ns.GetName("p"),
        (New-Object System.Xml.Linq.XElement($ns.GetName("pPr"),
            (New-Object System.Xml.Linq.XElement($ns.GetName("spacing"), (New-Object System.Xml.Linq.XAttribute($ns.GetName("before"), "20")), (New-Object System.Xml.Linq.XAttribute($ns.GetName("after"), "75")), (New-Object System.Xml.Linq.XAttribute($ns.GetName("line"), "310")), (New-Object System.Xml.Linq.XAttribute($ns.GetName("lineRule"), "auto"))))
        )),
        (New-Run $boxTitle $true "0F766E" 22)
    )
    $tc.Add($pTitle)

    $pScen = New-Object System.Xml.Linq.XElement($ns.GetName("p"),
        (New-Object System.Xml.Linq.XElement($ns.GetName("pPr"),
            (New-Object System.Xml.Linq.XElement($ns.GetName("spacing"), (New-Object System.Xml.Linq.XAttribute($ns.GetName("before"), "15")), (New-Object System.Xml.Linq.XAttribute($ns.GetName("after"), "70")), (New-Object System.Xml.Linq.XAttribute($ns.GetName("line"), "310")), (New-Object System.Xml.Linq.XAttribute($ns.GetName("lineRule"), "auto"))))
        )),
        (New-Run "Tình huống thực tế: " $true "0F172A" 20),
        (New-Run $scenario $false "334155" 20 $true)
    )
    $tc.Add($pScen)

    $idx = 1
    foreach ($st in $steps) {
        $pStep = New-Object System.Xml.Linq.XElement($ns.GetName("p"),
            (New-Object System.Xml.Linq.XElement($ns.GetName("pPr"),
                (New-Object System.Xml.Linq.XElement($ns.GetName("spacing"), (New-Object System.Xml.Linq.XAttribute($ns.GetName("before"), "15")), (New-Object System.Xml.Linq.XAttribute($ns.GetName("after"), "55")), (New-Object System.Xml.Linq.XAttribute($ns.GetName("line"), "310")), (New-Object System.Xml.Linq.XAttribute($ns.GetName("lineRule"), "auto")))),
                (New-Object System.Xml.Linq.XElement($ns.GetName("ind"), (New-Object System.Xml.Linq.XAttribute($ns.GetName("left"), "110"))))
            )),
            (New-Run "Bước ${idx}: " $true "0369A1" 20),
            (New-Run $st $false "1E293B" 20)
        )
        $tc.Add($pStep)
        $idx++
    }

    $pRes = New-Object System.Xml.Linq.XElement($ns.GetName("p"),
        (New-Object System.Xml.Linq.XElement($ns.GetName("pPr"),
            (New-Object System.Xml.Linq.XElement($ns.GetName("spacing"), (New-Object System.Xml.Linq.XAttribute($ns.GetName("before"), "25")), (New-Object System.Xml.Linq.XAttribute($ns.GetName("after"), "50")), (New-Object System.Xml.Linq.XAttribute($ns.GetName("line"), "310")), (New-Object System.Xml.Linq.XAttribute($ns.GetName("lineRule"), "auto"))))
        )),
        (New-Run "Kết quả nhìn thấy ngay trên màn hình: " $true "0F766E" 20),
        (New-Run $expectedResult $false "0F172A" 20)
    )
    $tc.Add($pRes)

    if ($tip -ne "") {
        $pTip = New-Object System.Xml.Linq.XElement($ns.GetName("p"),
            (New-Object System.Xml.Linq.XElement($ns.GetName("pPr"),
                (New-Object System.Xml.Linq.XElement($ns.GetName("spacing"), (New-Object System.Xml.Linq.XAttribute($ns.GetName("before"), "15")), (New-Object System.Xml.Linq.XAttribute($ns.GetName("after"), "20")), (New-Object System.Xml.Linq.XAttribute($ns.GetName("line"), "310")), (New-Object System.Xml.Linq.XAttribute($ns.GetName("lineRule"), "auto"))))
            )),
            (New-Run "Lưu ý kỹ thuật: " $true "B45309" 19),
            (New-Run $tip $false "334155" 19)
        )
        $tc.Add($pTip)
    }

    return New-Object System.Xml.Linq.XElement($ns.GetName("tbl"),
        (New-Object System.Xml.Linq.XElement($ns.GetName("tblPr"),
            (New-Object System.Xml.Linq.XElement($ns.GetName("tblW"), (New-Object System.Xml.Linq.XAttribute($ns.GetName("w"), "9638")), (New-Object System.Xml.Linq.XAttribute($ns.GetName("type"), "dxa")))),
            (New-Object System.Xml.Linq.XElement($ns.GetName("tblBorders"),
                (New-Object System.Xml.Linq.XElement($ns.GetName("top"), (New-Object System.Xml.Linq.XAttribute($ns.GetName("val"), "single")), (New-Object System.Xml.Linq.XAttribute($ns.GetName("sz"), "6")), (New-Object System.Xml.Linq.XAttribute($ns.GetName("space"), "0")), (New-Object System.Xml.Linq.XAttribute($ns.GetName("color"), "99F6E4")))),
                (New-Object System.Xml.Linq.XElement($ns.GetName("left"), (New-Object System.Xml.Linq.XAttribute($ns.GetName("val"), "single")), (New-Object System.Xml.Linq.XAttribute($ns.GetName("sz"), "24")), (New-Object System.Xml.Linq.XAttribute($ns.GetName("space"), "0")), (New-Object System.Xml.Linq.XAttribute($ns.GetName("color"), "0D9488")))),
                (New-Object System.Xml.Linq.XElement($ns.GetName("bottom"), (New-Object System.Xml.Linq.XAttribute($ns.GetName("val"), "single")), (New-Object System.Xml.Linq.XAttribute($ns.GetName("sz"), "6")), (New-Object System.Xml.Linq.XAttribute($ns.GetName("space"), "0")), (New-Object System.Xml.Linq.XAttribute($ns.GetName("color"), "99F6E4")))),
                (New-Object System.Xml.Linq.XElement($ns.GetName("right"), (New-Object System.Xml.Linq.XAttribute($ns.GetName("val"), "single")), (New-Object System.Xml.Linq.XAttribute($ns.GetName("sz"), "6")), (New-Object System.Xml.Linq.XAttribute($ns.GetName("space"), "0")), (New-Object System.Xml.Linq.XAttribute($ns.GetName("color"), "99F6E4"))))
            )),
            (New-Object System.Xml.Linq.XElement($ns.GetName("tblCellMar"),
                (New-Object System.Xml.Linq.XElement($ns.GetName("top"), (New-Object System.Xml.Linq.XAttribute($ns.GetName("w"), "130")), (New-Object System.Xml.Linq.XAttribute($ns.GetName("type"), "dxa")))),
                (New-Object System.Xml.Linq.XElement($ns.GetName("left"), (New-Object System.Xml.Linq.XAttribute($ns.GetName("w"), "180")), (New-Object System.Xml.Linq.XAttribute($ns.GetName("type"), "dxa")))),
                (New-Object System.Xml.Linq.XElement($ns.GetName("bottom"), (New-Object System.Xml.Linq.XAttribute($ns.GetName("w"), "130")), (New-Object System.Xml.Linq.XAttribute($ns.GetName("type"), "dxa")))),
                (New-Object System.Xml.Linq.XElement($ns.GetName("right"), (New-Object System.Xml.Linq.XAttribute($ns.GetName("w"), "160")), (New-Object System.Xml.Linq.XAttribute($ns.GetName("type"), "dxa"))))
            ))
        )),
        (New-Object System.Xml.Linq.XElement($ns.GetName("tblGrid"), (New-Object System.Xml.Linq.XElement($ns.GetName("gridCol"), (New-Object System.Xml.Linq.XAttribute($ns.GetName("w"), "9638")))))),
        (New-Object System.Xml.Linq.XElement($ns.GetName("tr"), (New-Object System.Xml.Linq.XElement($ns.GetName("trPr"), (New-Object System.Xml.Linq.XElement($ns.GetName("cantSplit"))))), $tc))
    )
}

function New-TableCell([int]$width, [string]$text, [bool]$bold = $false, [string]$fill = "") {
    $tcPr = New-Object System.Xml.Linq.XElement($ns.GetName("tcPr"),
        (New-Object System.Xml.Linq.XElement($ns.GetName("tcW"), (New-Object System.Xml.Linq.XAttribute($ns.GetName("w"), $width.ToString())), (New-Object System.Xml.Linq.XAttribute($ns.GetName("type"), "dxa"))))
    )
    if ($fill -ne "") {
        $tcPr.Add((New-Object System.Xml.Linq.XElement($ns.GetName("shd"), (New-Object System.Xml.Linq.XAttribute($ns.GetName("val"), "clear")), (New-Object System.Xml.Linq.XAttribute($ns.GetName("color"), "auto")), (New-Object System.Xml.Linq.XAttribute($ns.GetName("fill"), $fill)))))
    }
    $p = New-Object System.Xml.Linq.XElement($ns.GetName("p"),
        (New-Object System.Xml.Linq.XElement($ns.GetName("pPr"),
            (New-Object System.Xml.Linq.XElement($ns.GetName("spacing"), (New-Object System.Xml.Linq.XAttribute($ns.GetName("before"), "20")), (New-Object System.Xml.Linq.XAttribute($ns.GetName("after"), "20")), (New-Object System.Xml.Linq.XAttribute($ns.GetName("line"), "300")), (New-Object System.Xml.Linq.XAttribute($ns.GetName("lineRule"), "auto"))))
        )),
        (New-Run $text $bold "0F172A" 19)
    )
    return New-Object System.Xml.Linq.XElement($ns.GetName("tc"), $tcPr, $p)
}

$zip = [System.IO.Compression.ZipFile]::Open($docxPath, [System.IO.Compression.ZipArchiveMode]::Update)
try {
    $entry = $zip.GetEntry("word/document.xml")
    $sr = New-Object System.IO.StreamReader($entry.Open(), [System.Text.Encoding]::UTF8)
    $rawXml = $sr.ReadToEnd()
    $sr.Close()

    # 1. Text replacements for accuracy across existing paragraphs/tables
    $replacements = [ordered]@{
        "và Hình chụp giao diện thực tế." = "và hình chụp giao diện trực quan các màn hình trọng tâm."
        "Các cổng dịch vụ tích hợp" = "Các cổng dịch vụ & Yêu cầu nền tảng"
        "Web HTTPS :7150 • Web HTTP :5150 • Forward Proxy Phòng thi :8888 • Syslog UDP :5514" = "Windows 10/11/Server (.NET 8+) • Web :7150/:5150 • Proxy :8888 • Syslog UDP :5514 • SNMPv2c UDP :161/:1161"
        "Đầy đủ 19 màn hình chức năng + Màn hình TV SOC (/Wall) + Bot Telegram 2 chiều" = "20 màn hình trên 5 Nhóm Menu + Hồ sơ Node (/Nodes/Details) + TV SOC (/Wall) + Login RBAC (/Login) + LabAgent Phòng thi"
        "Phiên bản 2.5 — Cập nhật ngày 24/12/2026 (Đã gồm 2A/2B ARP Guard, USB Guard, Wi-Fi Radar)" = "Phiên bản 3.0 — Cập nhật ngày 30/12/2026 (Bổ sung Login RBAC, SNMP v2c MIB-II & VLAN, LabAgent Phòng thi, Chống Flood Syslog)"
        "đừng bấm thử tất cả 19 menu cùng lúc" = "đừng bấm thử tất cả 20 mục menu cùng lúc"
        "Trang chủ (/), Thiết bị & Dò LAN (/Nodes), Kết nối & Lưu lượng (/Traffic)" = "Đăng nhập (/Login), Trang chủ (/), Thiết bị & VLAN (/Nodes), Switch/Router SNMP v2c (/SnmpMonitor), Lưu lượng NIC (/Traffic)"
        "Forward Proxy (:8888 /ProxyServer), Giám sát Định kỳ 2A/2B (/SecurityWatchdog), Giám sát USB (/UsbGuard), Radar Wi-Fi (/WifiRadar)" = "Forward Proxy (:8888 /ProxyServer), Máy trạm Phòng thi Đa VLAN (/LabAgents), Giám sát 2A/2B (/SecurityWatchdog), USB (/UsbGuard), Wi-Fi (/WifiRadar)"
        "Dữ liệu lưu gọn trong tệp SQLite (school_net_monitor.db) và thư mục App_Data/ ngay bên trong dự án; tắt ứng dụng là giải phóng 100% tài nguyên." = "100% CSDL SQLite (school_net_monitor.db) và toàn bộ tệp cấu hình .json đều lưu cô lập gọn trong SchoolNetMonitor.Web/App_Data/ (đã chặn qua .gitignore để bảo vệ Token); xóa App_Data/*.db là reset sạch dữ liệu test."
        "dotnet bin\Release\net8.0\SchoolNetMonitor.Web.dll --urls ""https://localhost:7150;http://localhost:5150""" = "dotnet build -c Release ; dotnet run -c Release --urls ""https://0.0.0.0:7150;http://0.0.0.0:5150"" (dùng 0.0.0.0 để TV /Wall và máy phòng Lab truy cập qua LAN)"
        "bên trái là Thanh Menu 5 Nhóm chức năng; chính giữa là Không gian Làm việc." = "bên trái là Thanh Menu 5 Nhóm (1-Giám sát Hạ tầng, 2-Proxy & An ninh Mạng, 3-IDS/Syslog/Gói tin, 4-ML/SLA/Chất lượng, 5-Vận hành & Cấu hình). Đăng nhập lần đầu tại /Login với admin / Admin@123 (Toàn quyền) hoặc viewer / Viewer@123 (Chỉ xem / TV Wall)."
        "(4) Lưu lượng Tải xuống Thật (KB/s): tốc độ mạng máy đang tải thực tế kèm số phiên kết nối TCP." = "(4) Lưu lượng Trạm Giám sát (NIC KB/s): tốc độ card mạng của máy chủ giám sát kèm số phiên TCP; để đo băng thông từng cổng Switch toàn trường hãy mở /SnmpMonitor."
        "Hỗ trợ 3 kiểu đo thật: ICMP Ping" = "Hỗ trợ 4 kiểu đo thật: SNMP v2c UDP :161/:1161 (Switch/Router), ICMP Ping"
        "nhằm gom lỗi dây chuyền" = "kèm khai báo Tòa nhà / Phòng & VLAN ID nhằm gom lỗi dây chuyền"
        "Trang /Settings gồm 2 tab giúp bạn tinh chỉnh độ nhạy của hệ thống và kết nối điện thoại nhận tin nhắn khẩn cấp miễn phí qua Telegram:" = "Trang /Settings (yêu cầu quyền Admin) gồm 3 Tab giúp bạn tinh chỉnh ngưỡng AI, kết nối Telegram Bot 2 chiều (6 lệnh: /status, /scan, /incidents, /resolve, /sla, /maintenance) và đổi mật khẩu phân quyền RBAC (admin / viewer):"
        "Vẽ đường tốc độ Mbps và độ trễ qua các giờ (08h, 09h, 10h... 22h)" = "Hiển thị chế độ Song song 2 biểu đồ thang đo độc lập (Mbps và ms) trên trục khung giờ liên tục không nhảy cóc"
        "Mẹo nhỏ cho người mới: Sau khi thử xong, nhớ vào lại cài đặt Wi-Fi" = "Lưu ý HTTPS & Tường lửa: Proxy chặn HTTPS ở bước HTTP CONNECT :443 nên trình duyệt hiện ERR_TUNNEL_CONNECTION_FAILED mà không cần cài chứng chỉ CA. Nhớ mở Windows Firewall cổng TCP 8888 trên máy chủ và tắt Proxy trên điện thoại sau khi thử"
        "đặt tại thư mục Docs\ManualGenerator\ của dự án (chạy lệnh: dotnet run --project Docs\ManualGenerator)." = "đặt tại tệp Docs\UpdateManual.ps1 của dự án (chạy lệnh: powershell -ExecutionPolicy Bypass -File .\Docs\UpdateManual.ps1)."
    }

    foreach ($k in $replacements.Keys) {
        $escapedKey = [System.Security.SecurityElement]::Escape($k)
        $escapedVal = [System.Security.SecurityElement]::Escape($replacements[$k])
        $rawXml = $rawXml.Replace($escapedKey, $escapedVal)
        # Fallback direct replace in case quotes/amps weren't escaped identically
        $rawXml = $rawXml.Replace($k, $replacements[$k])
    }

    $xdoc = [System.Xml.Linq.XDocument]::Parse($rawXml)
    $body = $xdoc.Root.Element($ns.GetName("body"))

    # Idempotency guard: remove previously injected v3.0 sections if script is re-run
    $existingH2 = @($body.Elements($ns.GetName("p")) | Where-Object { $_.Value -like "Bài 1.5.*" -or $_.Value -like "Bài 3.5.*" })
    if ($existingH2.Count -eq 0) {
        # 2. Insert Bài 1.5 (SNMP v2c & VLAN) right before PHẦN 2
        $part2Heading = $body.Elements($ns.GetName("p")) | Where-Object { $_.Value -like "PHẦN 2*" } | Select-Object -First 1
        if ($part2Heading -ne $null) {
            $snmpEls = @(
                (New-Heading2 "Bài 1.5. Giám sát Switch / Router chuẩn SNMP v2c & Băng thông Cổng (/SnmpMonitor)"),
                (New-BodyPara "Trong mạng khuôn viên trường học chia nhiều Tòa nhà và VLAN, giao thức chuẩn công nghiệp để quản trị Switch/Router là SNMP v2c (RFC 1157 / RFC 3416 ASN.1 BER qua UDP :161). Trang /SnmpMonitor được lập trình thuần C# đọc trực tiếp cây thông tin MIB-II mà không phụ thuộc thư viện ngoài:"),
                (New-ListPara 1 "Đọc thông số phần cứng & bảng cổng ifTable (1.3.6.1.2.1.2.2.1): " "0F172A" "Hiển thị Tên thiết bị (sysName), Phiên bản hệ điều hành (sysDescr), Thời gian chạy liên tục (sysUpTime), trạng thái cắm/rút từng cổng Switch (UP / DOWN), tốc độ liên kết (Mbps/Gbps) và bộ đếm gói tin lỗi vật lý CRC (ifInErrors / ifOutErrors)."),
                (New-ListPara 1 "Tính băng thông thực tế từng cổng (ΔOctets → RX/TX Mbps): " "0F172A" "Từ 2 lần đo liên tiếp, hệ thống tự động tính tốc độ tải xuống/tải lên (Mbps) và hiệu suất % đường truyền trên từng cổng Switch (xử lý chuẩn cả trường hợp tràn số Counter32)."),
                (New-PracticeBox `
                    "VÍ DỤ THỰC HÀNH TRỰC QUAN — Đo băng thông cổng SNMP v2c ngay trên máy (10 giây, không cần Switch vật lý)" `
                    "Bạn cần thuyết trình cơ chế giám sát SNMP v2c MIB-II trước hội đồng bảo vệ ngay trên laptop cá nhân." `
                    @(
                        "Từ menu trái nhóm 'Giám sát Hạ tầng', bấm mở 'Switch / Router SNMP v2c' (/SnmpMonitor).",
                        "Hệ thống đã bật sẵn Local SNMPv2c Agent tại UDP 127.0.0.1:1161 (ánh xạ 100% số liệu Bytes/Errors thật từ các card mạng Windows của bạn sang chuẩn ASN.1 BER). Bấm nút 'Đo ngay'.",
                        "Chờ khoảng 3–5 giây (có thể mở 1 tab tải web để tạo lưu lượng) rồi bấm lại nút 'Đo ngay' lần thứ 2."
                    ) `
                    "Bảng cổng ifTable hiện đầy đủ các cổng mạng UP/DOWN kèm thông số băng thông thực tế ↓ RX Mbps / ↑ TX Mbps và hiệu suất % cổng. Khi triển khai tại trường, chỉ cần gõ IP Switch Cisco/MikroTik/TP-Link (cổng 161, Community 'public') là đọc ngay toàn bộ cổng Switch!"
                )
            )
            foreach ($el in $snmpEls) { $part2Heading.AddBeforeSelf($el) }
        }

        # 3. Insert Bài 3.5 (LabAgent Multi-VLAN Exam Room Monitoring) right before PHẦN 4
        $part4Heading = $body.Elements($ns.GetName("p")) | Where-Object { $_.Value -like "PHẦN 4*" } | Select-Object -First 1
        if ($part4Heading -ne $null) {
            $agentEls = @(
                (New-Heading2 "Bài 3.5. Giám sát Tập trung Máy trạm Phòng thi Đa VLAN (/LabAgents & SchoolNetLabAgent.ps1)"),
                (New-BodyPara "Giải quyết triệt để bài toán giám sát hàng chục máy tính thí sinh ở nhiều phòng Lab / tầng lầu / VLAN khác nhau (vượt qua giới hạn L2 của bảng ARP và giới hạn cục bộ của /UsbGuard trên máy chủ):"),
                (New-ListPara 1 "Kiến trúc Client–Server gọn nhẹ & 100% Chỉ Đọc: " "0F172A" "Mỗi máy tính học sinh chạy tệp script nhẹ Tools\LabAgent\SchoolNetLabAgent.ps1 (hoặc tải trực tiếp từ nút 'Tải Script LabAgent' trên trang /LabAgents). Định kỳ 5 giây, Agent gửi gói Heartbeat xác thực qua khóa X-Agent-Key về API /api/agent/heartbeat."),
                (New-ListPara 1 "Bắt đồng thời 3 hành vi gian lận phòng thi từ xa: " "0F172A" "(1) Thí sinh cắm USB lưu trữ vào máy con ở bất kỳ bàn nào; (2) Thí sinh cắm cáp chia mạng 4G điện thoại (USB RNDIS); (3) Thí sinh tự ý vào cài đặt Windows TẮT Forward Proxy :8888 để lách luật vào ChatGPT!"),
                (New-PracticeBox `
                    "VÍ DỤ THỰC HÀNH TRỰC QUAN — Demo bắt sống sinh viên cắm USB & tắt Proxy ở máy số 15 phòng Lab B201" `
                    "Giám thị ngồi tại phòng trực trung tâm (VLAN 10) cần giám sát 40 máy phòng thi tầng 2 (VLAN 20) và tầng 3 (VLAN 30)." `
                    @(
                        "Mở menu 'Proxy & An ninh Mạng' → 'Máy trạm Phòng thi (Agent)' (/LabAgents) → bấm 'Bật Chế độ Thi Toàn Phòng Lab'.",
                        "Tại thanh Kiểm thử Nhanh, bấm nút '1. Máy PC-01 (An toàn)' để thấy máy hợp lệ hiện màu xanh; sau đó bấm '2. Máy PC-15 (Cắm trộm USB Kingston 32GB!)' và '3. Máy PC-08 (Tự tắt Proxy :8888!)'.",
                        "Để chạy thật trên máy Windows phòng máy, bấm 'Tải Script LabAgent (.ps1)' và chạy dòng lệnh PowerShell hiển thị sẵn trên màn hình."
                    ) `
                    "Các máy vi phạm lập tức chuyển đỏ 'VI PHẠM!', chỉ rõ số phòng, số bàn, tên tài khoản sinh viên, đồng bộ sang trang /Incidents và bắn tin nhắn khẩn cấp về Telegram của giám thị!"
                )
            )
            foreach ($el in $agentEls) { $part4Heading.AddBeforeSelf($el) }
        }

        # 4. Append new FAQ rows (Windows Firewall, Reset App_Data, Viewer Read-Only) + Version v3.0 changelog row
        $allTables = @($body.Elements($ns.GetName("tbl")))
        if ($allTables.Count -ge 2) {
            $faqTable = $allTables[$allTables.Count - 2]
            $faqRows = @(
                @(
                    "Điện thoại / Máy con phòng Lab cùng mạng không kết nối được Proxy :8888 hoặc Syslog :5514",
                    "Windows Defender Firewall trên máy chủ đang chặn kết nối đến (đặc biệt khi Wi-Fi để chế độ Public Network).",
                    "Mở PowerShell (Run as Admin) trên máy chủ chạy: New-NetFirewallRule -DisplayName 'SchoolNet SOC' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 7150,5150,8888"
                ),
                @(
                    "Muốn xóa sạch dữ liệu thử nghiệm cũ trước giờ lên thuyết trình / bàn giao mới",
                    "CSDL SQLite và trạng thái sự cố các lần test trước đang lưu trong thư mục App_Data/.",
                    "Tắt ứng dụng → vào thư mục SchoolNetMonitor.Web\App_Data\ xóa tệp school_net_monitor.db và các tệp *-state.json → bật lại Web để khởi tạo sạch 100%."
                ),
                @(
                    "Bấm vào /Settings, /ProxyServer hoặc /Maintenance hiện thông báo 'Chế độ Chỉ Xem (Viewer)'",
                    "Đang đăng nhập bằng tài khoản trực màn hình TV (viewer / Viewer@123).",
                    "Bấm nút 'Thoát' ở góc phải trên cùng (hoặc nút Đổi tài khoản) và đăng nhập bằng admin / Admin@123."
                )
            )
            foreach ($r in $faqRows) {
                $tr = New-Object System.Xml.Linq.XElement($ns.GetName("tr"),
                    (New-Object System.Xml.Linq.XElement($ns.GetName("trPr"), (New-Object System.Xml.Linq.XElement($ns.GetName("cantSplit"))))),
                    (New-TableCell 2900 $r[0] $true "F8FAFC"),
                    (New-TableCell 3200 $r[1] $false ""),
                    (New-TableCell 3538 $r[2] $false "")
                )
                $faqTable.Add($tr)
            }

            $verTable = $allTables[$allTables.Count - 1]
            $v3Row = New-Object System.Xml.Linq.XElement($ns.GetName("tr"),
                (New-Object System.Xml.Linq.XElement($ns.GetName("trPr"), (New-Object System.Xml.Linq.XElement($ns.GetName("cantSplit"))))),
                (New-TableCell 1450 "v3.0" $true "F0FDFA"),
                (New-TableCell 1750 "30/12/2026" $false "F0FDFA"),
                (New-TableCell 6438 "Chuẩn hóa kiến trúc Campus Network SOC: Bổ sung Đăng nhập Phân quyền RBAC (/Login: Admin & Viewer), Giám sát Switch/Router chuẩn SNMP v2c MIB-II & ifTable (/SnmpMonitor + Local Agent :1161), Quy hoạch Tòa nhà & VLAN tại /Nodes, Giám sát Máy trạm Phòng thi Đa VLAN (/LabAgents + SchoolNetLabAgent.ps1), Chống Flood & IP Whitelist Syslog (:5514), Gộp cảnh báo trùng (×N), Biểu đồ ISP 2 thang đo độc lập và cô lập 100% dữ liệu vào App_Data/." $false "F0FDFA")
            )
            $verTable.Add($v3Row)
        }
    }

    # Write updated XML cleanly back into the .docx archive
    $entry.Delete()
    $newEntry = $zip.CreateEntry("word/document.xml", [System.IO.Compression.CompressionLevel]::Optimal)
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $sw = New-Object System.IO.StreamWriter($newEntry.Open(), $utf8NoBom)
    $xdoc.Save($sw)
    $sw.Close()
}
finally {
    $zip.Dispose()
}

Write-Host "Đã cập nhật thành công $docxPath lên Phiên bản 3.0!" -ForegroundColor Green

