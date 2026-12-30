using Microsoft.AspNetCore.Components.Authorization;
using Radzen;

namespace SchoolNetMonitor.Web.Services;

/// <summary>
/// Kiểm soát phân quyền RBAC phía máy chủ cho các thao tác Ghi / Xóa / Thay đổi cấu hình trên các màn hình Blazor:
/// Tài khoản Viewer vẫn được xem toàn bộ Dashboard, biểu đồ và xuất báo cáo Excel, nhưng bị chặn mọi thao tác chỉnh sửa.
/// </summary>
public class SocRoleGuard
{
    private readonly AuthenticationStateProvider _authProvider;
    private readonly NotificationService _notifications;

    public SocRoleGuard(AuthenticationStateProvider authProvider, NotificationService notifications)
    {
        _authProvider = authProvider;
        _notifications = notifications;
    }

    public async Task<bool> IsAdminAsync()
    {
        var state = await _authProvider.GetAuthenticationStateAsync();
        return state.User.Identity?.IsAuthenticated == true && state.User.IsInRole("Admin");
    }

    public async Task<bool> EnsureAdminAsync(string actionLabel = "thay đổi cấu hình hoặc xóa dữ liệu")
    {
        if (await IsAdminAsync())
        {
            return true;
        }

        _notifications.Notify(
            NotificationSeverity.Warning,
            "Không đủ quyền hạn (RBAC)",
            $"Tài khoản Giám sát viên (Viewer) chỉ có quyền Xem — không được phép {actionLabel}.");
        return false;
    }
}
