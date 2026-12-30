namespace SchoolNetMonitor.Web.Models;

public class SocUserAccount
{
    public string Username { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public string Role { get; set; } = "Viewer"; // Admin | Viewer
    public string PasswordSalt { get; set; } = string.Empty;
    public string PasswordHash { get; set; } = string.Empty;
}

public class SocAuthSettings
{
    public List<SocUserAccount> Accounts { get; set; } = new();
}
