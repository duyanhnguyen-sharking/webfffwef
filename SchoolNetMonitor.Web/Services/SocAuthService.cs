using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SchoolNetMonitor.Web.Models;

namespace SchoolNetMonitor.Web.Services;

public class SocAuthService
{
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };
    private readonly string _filePath;
    private readonly object _fileLock = new();

    public SocAuthService(IWebHostEnvironment env)
    {
        var appDataDir = Path.Combine(env.ContentRootPath, "App_Data");
        Directory.CreateDirectory(appDataDir);
        _filePath = Path.Combine(appDataDir, "auth-settings.json");

        EnsureSeeded();
    }

    public List<(string Username, string DisplayName, string Role)> GetAccountSummaries()
    {
        var settings = Load();
        return settings.Accounts
            .Select(a => (a.Username, a.DisplayName, a.Role))
            .ToList();
    }

    public SocUserAccount? ValidateCredentials(string? username, string? password)
    {
        var cleanUser = (username ?? string.Empty).Trim();
        var rawPass = password ?? string.Empty;
        if (string.IsNullOrWhiteSpace(cleanUser) || string.IsNullOrEmpty(rawPass))
        {
            return null;
        }

        var settings = Load();
        var account = settings.Accounts.FirstOrDefault(a =>
            string.Equals(a.Username, cleanUser, StringComparison.OrdinalIgnoreCase));
        if (account == null)
        {
            return null;
        }

        var computed = ComputeHash(rawPass, account.PasswordSalt);
        return CryptographicOperations.FixedTimeEquals(
            Encoding.UTF8.GetBytes(computed),
            Encoding.UTF8.GetBytes(account.PasswordHash))
            ? account
            : null;
    }

    public (bool Success, string Message) ChangePassword(string username, string newPassword)
    {
        var cleanUser = (username ?? string.Empty).Trim();
        var pass = (newPassword ?? string.Empty).Trim();
        if (pass.Length < 6)
        {
            return (false, "Mật khẩu mới phải có ít nhất 6 ký tự.");
        }

        lock (_fileLock)
        {
            var settings = LoadInternal();
            var acc = settings.Accounts.FirstOrDefault(a =>
                string.Equals(a.Username, cleanUser, StringComparison.OrdinalIgnoreCase));
            if (acc == null)
            {
                return (false, $"Không tìm thấy tài khoản '{cleanUser}'.");
            }

            acc.PasswordSalt = Guid.NewGuid().ToString("N");
            acc.PasswordHash = ComputeHash(pass, acc.PasswordSalt);
            SaveInternal(settings);
        }

        return (true, $"Đã cập nhật mật khẩu mới cho tài khoản '{cleanUser}'.");
    }

    private void EnsureSeeded()
    {
        lock (_fileLock)
        {
            var settings = LoadInternal();
            var changed = false;

            if (!settings.Accounts.Any(a => string.Equals(a.Username, "admin", StringComparison.OrdinalIgnoreCase)))
            {
                var salt = Guid.NewGuid().ToString("N");
                settings.Accounts.Add(new SocUserAccount
                {
                    Username = "admin",
                    DisplayName = "Quản trị viên Mạng (SOC Admin)",
                    Role = "Admin",
                    PasswordSalt = salt,
                    PasswordHash = ComputeHash("Admin@123", salt)
                });
                changed = true;
            }

            if (!settings.Accounts.Any(a => string.Equals(a.Username, "viewer", StringComparison.OrdinalIgnoreCase)))
            {
                var salt = Guid.NewGuid().ToString("N");
                settings.Accounts.Add(new SocUserAccount
                {
                    Username = "viewer",
                    DisplayName = "Giám sát viên / Màn hình TV Wall",
                    Role = "Viewer",
                    PasswordSalt = salt,
                    PasswordHash = ComputeHash("Viewer@123", salt)
                });
                changed = true;
            }

            if (changed || !File.Exists(_filePath))
            {
                SaveInternal(settings);
            }
        }
    }

    private SocAuthSettings Load()
    {
        lock (_fileLock)
        {
            return LoadInternal();
        }
    }

    private SocAuthSettings LoadInternal()
    {
        if (!File.Exists(_filePath))
        {
            return new SocAuthSettings();
        }

        try
        {
            var json = File.ReadAllText(_filePath, Encoding.UTF8);
            return JsonSerializer.Deserialize<SocAuthSettings>(json) ?? new SocAuthSettings();
        }
        catch
        {
            return new SocAuthSettings();
        }
    }

    private void SaveInternal(SocAuthSettings settings)
    {
        File.WriteAllText(_filePath, JsonSerializer.Serialize(settings, JsonOptions), Encoding.UTF8);
    }

    private static string ComputeHash(string password, string salt)
    {
        var bytes = Encoding.UTF8.GetBytes($"{salt}:{password}");
        var hash = SHA256.HashData(bytes);
        return Convert.ToHexString(hash);
    }
}
