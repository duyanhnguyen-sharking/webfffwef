namespace SchoolNetMonitor.Web.Services;

public static class VietnamTimeHelper
{
    private static readonly TimeZoneInfo VnTimeZone = ResolveVietnamTimeZone();

    public static DateTimeOffset NowVietnam()
        => TimeZoneInfo.ConvertTime(DateTimeOffset.UtcNow, VnTimeZone);

    public static bool TryParseVietnamLocalToUtc(string? input, out DateTime utcDateTime)
    {
        utcDateTime = default;
        if (string.IsNullOrWhiteSpace(input))
        {
            return false;
        }

        if (!DateTime.TryParse(
                input.Trim(),
                System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.None,
                out var parsed))
        {
            return false;
        }

        var unspecified = DateTime.SpecifyKind(parsed, DateTimeKind.Unspecified);
        utcDateTime = TimeZoneInfo.ConvertTimeToUtc(unspecified, VnTimeZone);
        return true;
    }

    public static string Format(DateTime utcDateTime, string format = "dd/MM HH:mm:ss")
    {
        var utc = utcDateTime.Kind == DateTimeKind.Utc
            ? utcDateTime
            : DateTime.SpecifyKind(utcDateTime, DateTimeKind.Utc);

        var local = TimeZoneInfo.ConvertTimeFromUtc(utc, VnTimeZone);
        return local.ToString(format);
    }

    private static TimeZoneInfo ResolveVietnamTimeZone()
    {
        try
        {
            return TimeZoneInfo.FindSystemTimeZoneById("SE Asia Standard Time");
        }
        catch
        {
            return TimeZoneInfo.CreateCustomTimeZone("VN", TimeSpan.FromHours(7), "Vietnam Time", "Vietnam Time");
        }
    }
}
