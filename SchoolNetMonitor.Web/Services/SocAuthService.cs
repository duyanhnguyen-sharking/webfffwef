using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SchoolNetMonitor.Web.Models;

namespace SchoolNetMonitor.Web.Services;

public class SocAuthService
{
    private const int Pbkdf2Iterations = 100_000;
    private const int Pbkdf2KeyBytes = 32;
    public const int MaxFailedLoginAttempts = 5;
    private static readonly TimeSpan FailureWindow = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan LockoutDuration = TimeSpan.FromMinutes(5);

    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };
    private readonly string _filePath;
    private readonly object _fileLock = new();
    private readonly object _attemptLock = new();
    private readonly ConcurrentDictionary<string, LoginAttemptTracker> _loginAttempts = new(StringComparer.OrdinalIgnoreCase);

    private sealed class LoginAttemptTracker
    {
        public int FailedCount { get; set; }
        public DateTime FirstFailureUtc { get; set; }
        public DateTime LastFailureUtc { get; set; }
        public DateTime? LockedUntilUtc { get; set; }
    }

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

        if (!VerifyPasswordHash(rawPass, account.PasswordSalt, account.PasswordHash, out var needsUpgrade))
        {
            return null;
        }

        if (needsUpgrade)
        {
            lock (_fileLock)
            {
                var freshSettings = LoadInternal();
                var freshAcc = freshSettings.Accounts.FirstOrDefault(a =>
                    string.Equals(a.Username, cleanUser, StringComparison.OrdinalIgnoreCase));
                if (freshAcc != null)
                {
                    freshAcc.PasswordSalt = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
                    freshAcc.PasswordHash = ComputeHash(rawPass, freshAcc.PasswordSalt);
                    SaveInternal(freshSettings);
                    account = freshAcc;
                }
            }
        }

        return account;
    }

    public (bool Allowed, int RetryAfterSeconds, int RemainingAttempts) CheckLoginAllowed(string? clientIp)
    {
        var key = NormalizeIpKey(clientIp);
        var now = DateTime.UtcNow;

        lock (_attemptLock)
        {
            PruneStaleAttemptEntriesNoLock(now);

            if (!_loginAttempts.TryGetValue(key, out var state))
            {
                return (true, 0, MaxFailedLoginAttempts);
            }

            if (state.LockedUntilUtc.HasValue)
            {
                if (state.LockedUntilUtc.Value > now)
                {
                    var retrySec = Math.Max(1, (int)Math.Ceiling((state.LockedUntilUtc.Value - now).TotalSeconds));
                    return (false, retrySec, 0);
                }

                _loginAttempts.TryRemove(key, out _);
                return (true, 0, MaxFailedLoginAttempts);
            }

            if (now - state.LastFailureUtc > FailureWindow)
            {
                _loginAttempts.TryRemove(key, out _);
                return (true, 0, MaxFailedLoginAttempts);
            }

            return (true, 0, Math.Max(1, MaxFailedLoginAttempts - state.FailedCount));
        }
    }

    public (bool IsNowLocked, int RetryAfterSeconds, int RemainingAttempts) RecordLoginFailure(string? clientIp)
    {
        var key = NormalizeIpKey(clientIp);
        var now = DateTime.UtcNow;

        lock (_attemptLock)
        {
            PruneStaleAttemptEntriesNoLock(now);

            var state = _loginAttempts.GetOrAdd(key, _ => new LoginAttemptTracker
            {
                FirstFailureUtc = now,
                LastFailureUtc = now
            });

            if ((state.LockedUntilUtc.HasValue && state.LockedUntilUtc.Value <= now)
                || (now - state.LastFailureUtc > FailureWindow))
            {
                state.FailedCount = 0;
                state.FirstFailureUtc = now;
                state.LockedUntilUtc = null;
            }

            state.FailedCount++;
            state.LastFailureUtc = now;

            if (state.FailedCount >= MaxFailedLoginAttempts)
            {
                state.LockedUntilUtc = now.Add(LockoutDuration);
                var retrySec = (int)Math.Ceiling(LockoutDuration.TotalSeconds);
                return (true, retrySec, 0);
            }

            return (false, 0, Math.Max(0, MaxFailedLoginAttempts - state.FailedCount));
        }
    }

    public void RecordLoginSuccess(string? clientIp)
    {
        var key = NormalizeIpKey(clientIp);
        _loginAttempts.TryRemove(key, out _);
    }

    private static string NormalizeIpKey(string? clientIp)
        => string.IsNullOrWhiteSpace(clientIp) ? "unknown" : clientIp.Trim();

    private void PruneStaleAttemptEntriesNoLock(DateTime nowUtc)
    {
        if (_loginAttempts.Count < 128)
        {
            return;
        }

        foreach (var kv in _loginAttempts)
        {
            var expiredLock = kv.Value.LockedUntilUtc.HasValue && kv.Value.LockedUntilUtc.Value <= nowUtc;
            var expiredWindow = !kv.Value.LockedUntilUtc.HasValue && (nowUtc - kv.Value.LastFailureUtc > FailureWindow);
            if (expiredLock || expiredWindow)
            {
                _loginAttempts.TryRemove(kv.Key, out _);
            }
        }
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

            acc.PasswordSalt = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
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
        var saltBytes = Encoding.UTF8.GetBytes(salt);
        var derived = Rfc2898DeriveBytes.Pbkdf2(
            Encoding.UTF8.GetBytes(password),
            saltBytes,
            Pbkdf2Iterations,
            HashAlgorithmName.SHA256,
            Pbkdf2KeyBytes);
        return $"PBKDF2${Pbkdf2Iterations}${Convert.ToHexString(derived)}";
    }

    private static bool VerifyPasswordHash(string password, string salt, string storedHash, out bool needsUpgrade)
    {
        needsUpgrade = false;
        if (string.IsNullOrWhiteSpace(storedHash))
        {
            return false;
        }

        if (storedHash.StartsWith("PBKDF2$", StringComparison.Ordinal))
        {
            var parts = storedHash.Split('$');
            if (parts.Length != 3 || !int.TryParse(parts[1], out var iterations) || iterations < 10_000)
            {
                return false;
            }

            byte[] expectedBytes;
            try
            {
                expectedBytes = Convert.FromHexString(parts[2]);
            }
            catch
            {
                return false;
            }

            var actualBytes = Rfc2898DeriveBytes.Pbkdf2(
                Encoding.UTF8.GetBytes(password),
                Encoding.UTF8.GetBytes(salt),
                iterations,
                HashAlgorithmName.SHA256,
                expectedBytes.Length);

            var ok = CryptographicOperations.FixedTimeEquals(actualBytes, expectedBytes);
            if (ok && iterations < Pbkdf2Iterations)
            {
                needsUpgrade = true;
            }
            return ok;
        }

        // Tương thích ngược tự động với hash SHA-256 1 vòng cũ và tự nâng cấp lên PBKDF2 ngay khi đăng nhập đúng.
        var legacyBytes = Encoding.UTF8.GetBytes($"{salt}:{password}");
        var legacyHex = Convert.ToHexString(SHA256.HashData(legacyBytes));
        var legacyOk = CryptographicOperations.FixedTimeEquals(
            Encoding.UTF8.GetBytes(legacyHex),
            Encoding.UTF8.GetBytes(storedHash));
        if (legacyOk)
        {
            needsUpgrade = true;
        }
        return legacyOk;
    }
}
