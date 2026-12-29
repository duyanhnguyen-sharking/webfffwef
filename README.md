# SchoolNetMonitor — Hệ thống Giám sát Hạ tầng Mạng Thực tế (.NET 8)

Ứng dụng Web quản trị và giám sát mạng trực tiếp trên **Visual Studio 2022 + .NET 8** (ASP.NET Core MVC + SignalR + ML.NET + SQLite).

## Tính năng chính (100% dữ liệu thật)
- **Tự động nhận diện mạng đang kết nối:** Tự đọc thông số card Wi-Fi/Ethernet, IP cục bộ, Default Gateway, DNS Server và tốc độ đường truyền thật.
- **Dò quét thiết bị thật trong LAN (`/Nodes/Discover`):** Quét ARP + Ping subnet để phát hiện các thiết bị thật đang hoạt động (Router, máy trạm, AP...) và thêm vào giám sát chỉ với 1 cú click.
- **Giám sát đa giao thức:** ICMP Ping (đo độ trễ & mất gói tin), kiểm tra cổng TCP, và kiểm tra HTTP/HTTPS URL (website thật).
- **Theo dõi Kết nối & Lưu lượng Thật (`/Traffic`):** Đọc băng thông Upload/Download KB/s, gói tin lỗi/rớt, bảng kết nối TCP đang hoạt động (`IPGlobalProperties`) và phát hiện IP mở quá nhiều kết nối đồng thời.
- **Phân tích thông minh & Cảnh báo:** Tự quét nền 10s/lần, cập nhật real-time qua SignalR + Chart.js, phát hiện đột biến độ trễ bằng `ML.NET SSA + Noise Guard`, suy luận nguyên nhân gốc (`Root Cause Correlation`) và gửi cảnh báo về Telegram Bot.

## Cách chạy
1. Mở [SchoolNetMonitor.sln](SchoolNetMonitor.sln) bằng **Visual Studio 2022**.
2. Nhấn **F5** để khởi chạy.
