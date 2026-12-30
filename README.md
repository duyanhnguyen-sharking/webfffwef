# SchoolNetMonitor v3.0 — Hệ thống Giám sát Hạ tầng, Phòng thi & An ninh Mạng Trường học (.NET 8 & Radzen.Blazor)

Trung tâm điều hành & giám sát hạ tầng mạng khuôn viên trường học (**Campus Network SOC**) xây dựng trên nền tảng **C# ASP.NET Core 8**, **Radzen.Blazor Interactive Server**, **SQLite (WAL Mode)** và **ML.NET 3.0 TimeSeries (SSA)**.

---

## 1. Yêu cầu Hệ thống & Quyền hạn Vận hành
- **Hệ điều hành:** Windows 10 / Windows 11 hoặc Windows Server 2019+ (hệ thống sử dụng `pnputil`, Windows WLAN API, `IPGlobalProperties` và Raw Socket của Windows).
- **Môi trường Runtime / SDK:** `.NET 8.0 SDK` (hoặc `.NET 9+` nhờ cơ chế `rollForward: latestMajor` trong `global.json`).
- **Quyền hạn người dùng:**
  - **Quyền User chuẩn (không cần Admin):** Chạy tốt 95% chức năng (Dashboard, SNMP v2c, Dò LAN, Proxy `:8888`, USB Guard chỉ đọc, Radar Wi-Fi, Syslog `:5514`, LabAgent, Nạp file `.pcap`, AI ML.NET, Telegram 2 chiều).
  - **Quyền `Run as administrator`:** Chỉ bắt buộc khi dùng **Tab 2 — Bắt gói tin trực tiếp qua Windows Raw Socket** tại trang `/PacketAnalyzer` hoặc khi muốn mở cổng hệ thống `< 1024`.

---

## 2. Kiến trúc 5 Nhóm Menu Chức năng (20 Màn hình + TV Wall + LabAgent)

1. **Giám sát Hạ tầng:**
   - `/` — Tổng quan Hạ tầng Mạng (Bản đồ luồng, Radar vòng tròn, Chỉ số rủi ro AI SOC, Sóng độ trễ thực tế, Gộp cảnh báo trùng `×N`).
   - `/Nodes` (+ `/Nodes/Details/{id}`) — Quản lý thiết bị, Quy hoạch **Tòa nhà / Phòng & VLAN ID**, Cây Cha–Con (**Root-Cause Correlation**) và Dò quét LAN thật.
   - `/SnmpMonitor` — **Giám sát Switch / Router chuẩn SNMP v2c (RFC 1157/3416 ASN.1 BER):** Đọc MIB-II (`sysName`, `sysDescr`, `sysUpTime`), bảng cổng `ifTable` (Up/Down, tốc độ Gbps, gói lỗi CRC) và tính băng thông `RX/TX Mbps` thực tế từ `ΔOctets` (tích hợp sẵn Local SNMP Agent `127.0.0.1:1161` đọc card mạng thật để demo tức thì).
   - `/Traffic` — Đọc trực tiếp lưu lượng card mạng trạm giám sát, bảng kết nối TCP và 6 nhóm cổng lắng nghe.
2. **Proxy & An ninh Mạng (Phòng thi & Lớp truy cập):**
   - `/SecurityAudit` — Quét 16 cổng nhạy cảm LAN, kiểm tra rò rỉ Header/SSL Proxy và Traceroute.
   - `/ProxyServer` — HTTP/HTTPS `CONNECT` Forward Proxy (`:8888`) kèm **Chế độ Phòng thi 1 chạm** (chặn AI giải đề & mạng xã hội, xuất Squid Access Log).
   - `/LabAgents` — **Giám sát Tập trung Máy trạm Phòng thi Đa VLAN (`SchoolNetLabAgent.ps1`):** Thu nhận tín hiệu từ các máy tính học sinh ở nhiều phòng Lab/VLAN để bắt sống hành vi cắm USB, cắm cáp 4G RNDIS hoặc tự ý tắt Proxy `:8888`.
   - `/SecurityWatchdog` — Giám sát cổng Baseline, hạn chứng chỉ SSL, Kho MAC Tin cậy (2A) & Chống ARP Spoofing/MITM (2B, khóa MAC Gateway riêng theo từng IP/mạng).
   - `/UsbGuard` — Trạm cảm biến cổng USB & phần cứng vật lý chế độ Chỉ Đọc (phân biệt Serial cứng).
   - `/WifiRadar` — Phát hiện Wi-Fi giả mạo (Evil Twin), điểm phát 4G Hotspot và phân tích nghẽn kênh 2.4/5 GHz (`%` & `dBm`).
   - `/DomainSecurity` — Kiểm toán bảo mật tên miền trường học (SPF, DMARC, DKIM, CAA, chống DNS Hijacking).
3. **IDS, Syslog & Gói tin:**
   - `/LogIds` — Phân tích nhật ký Squid/Nginx/IIS/Suricata qua 12 bộ luật chữ ký IDS.
   - `/Syslog` — Trạm thu gom UDP Syslog (`:5514`) thời gian thực kèm 6 luật IDS, **IP Whitelist** và **Rate-Limit chống UDP Flood**.
   - `/PacketAnalyzer` — Giải mã nhị phân tệp Wireshark `.pcap / .pcapng` (DPI: DNS, HTTP, TLS SNI, Port Scan, ARP Spoofing) & bắt gói trực tiếp.
4. **ML, SLA & Chất lượng:**
   - `/AiBenchmark` — Thực nghiệm đối chiếu ML.NET SSA + Noise Guard với ngưỡng tĩnh & chấm điểm 4 thuật toán phân loại trên CSV.
   - `/Sla` — Báo cáo cam kết chất lượng Uptime %, MTTD, MTTR tới 90 ngày (xuất CSV).
   - `/IspQuality` — Trạm đo tốc độ Internet định kỳ, biểu đồ song song 2 thang đo độc lập (`Mbps` & `ms`) theo khung giờ Việt Nam và so sánh 3 máy chủ DNS.
5. **Vận hành & Cấu hình (+ Phân quyền RBAC):**
   - `/Incidents` — Quản lý & đóng sự cố tập trung (tự động gộp sự cố lặp `×N`).
   - `/Maintenance` & `/Wall` — Lịch bảo trì chống báo giả & Màn hình TV SOC trực 24/7.
   - `/Settings` & `/Login` — Chỉnh ngưỡng AI, kết nối **Telegram Bot 2 chiều** (`/status`, `/scan`, `/incidents`, `/resolve`, `/sla`, `/maintenance`) và quản lý **Phân quyền 2 vai trò (`Admin` / `Viewer`)**.

---

## 3. Tài khoản Đăng nhập Mặc định (`/Login`)
- **Quản trị viên (Toàn quyền cấu hình):** `admin` / `Admin@123`
- **Giám sát viên / Màn hình TV `/Wall` (Chế độ Chỉ Xem, giữ phiên 30 ngày):** `viewer` / `Viewer@123`
*(Đổi mật khẩu ngay sau khi đăng nhập tại `/Settings` → Tab 3).*

---

## 4. Cách Khởi chạy & Triển khai Phòng máy

### Cách 1: Mở bằng Visual Studio 2022
1. Mở tệp `SchoolNetMonitor.sln` bằng **Visual Studio 2022**.
2. Chọn cấu hình `https` và nhấn **F5** (trình duyệt mở `https://localhost:7150`).

### Cách 2: Build & Chạy bản Release siêu nhẹ qua PowerShell (Khuyên dùng khi Demo / Triển khai)
```powershell
dotnet build SchoolNetMonitor.sln -c Release
dotnet run -c Release --project SchoolNetMonitor.Web --urls "https://0.0.0.0:7150;http://0.0.0.0:5150"
```

### Mở Tường lửa Windows (Khi kết nối Điện thoại / Máy con Phòng Lab qua Wi-Fi/LAN)
Chạy PowerShell (quyền Administrator) 1 lần trên máy chủ để cho phép máy trạm phòng thi gọi vào Web, Proxy `:8888` và Syslog `:5514`:
```powershell
New-NetFirewallRule -DisplayName "SchoolNetMonitor SOC Ports" -Direction Inbound -Action Allow -Protocol TCP -LocalPort 7150,5150,8888
New-NetFirewallRule -DisplayName "SchoolNetMonitor Syslog UDP" -Direction Inbound -Action Allow -Protocol UDP -LocalPort 5514
```

### Chạy `LabAgent` trên Máy con Phòng thi (`Tools\LabAgent\SchoolNetLabAgent.ps1`)
```powershell
powershell -ExecutionPolicy Bypass -File .\Tools\LabAgent\SchoolNetLabAgent.ps1 -ServerUrl "https://<IP-MAY-CHU>:7150" -ApiKey "snm-campus-lab-2026" -LabRoom "Phòng Lab B201" -SeatCode "PC-01" -VlanId 20
```

---

## 5. Quản trị & Làm sạch Dữ liệu (`App_Data/`)
Toàn bộ CSDL SQLite (`school_net_monitor.db`) và các tệp cấu hình/trạng thái `.json`, khóa mã hóa, nhật ký Proxy đều được cô lập gọn trong thư mục `SchoolNetMonitor.Web/App_Data/` (đã được bảo vệ bởi `.gitignore` để không bao giờ lộ Token hay dữ liệu cá nhân khi đẩy code lên Git). Để reset dữ liệu thử nghiệm về trạng thái mới tinh trước buổi bảo vệ, chỉ cần tắt ứng dụng và xóa tệp `SchoolNetMonitor.Web/App_Data/school_net_monitor.db` cùng các tệp `*-state.json`.
