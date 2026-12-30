using System.Diagnostics;

namespace SchoolNetMonitor.Web.Services;

public class RealAccessLogMiddleware
{
    private static readonly string[] IgnoredPrefixes =
    {
        "/css/",
        "/js/",
        "/lib/",
        "/hubs/",
        "/favicon.ico",
        "/Traffic/LiveData",
        "/Home/LiveSnapshot"
    };

    private readonly RequestDelegate _next;

    public RealAccessLogMiddleware(RequestDelegate next)
    {
        _next = next;
    }

    public async Task InvokeAsync(HttpContext context, LogIdsService logIdsService)
    {
        var path = context.Request.Path.Value ?? "/";
        if (ShouldIgnore(path))
        {
            await _next(context);
            return;
        }

        var sw = Stopwatch.StartNew();
        try
        {
            await _next(context);
        }
        finally
        {
            sw.Stop();
            try
            {
                var ip = context.Connection.RemoteIpAddress?.ToString() ?? "-";
                var rawTarget = path + (context.Request.QueryString.HasValue ? context.Request.QueryString.Value : string.Empty);
                var userAgent = context.Request.Headers.UserAgent.ToString();
                var xff = context.Request.Headers["X-Forwarded-For"].FirstOrDefault();
                var via = context.Request.Headers["Via"].FirstOrDefault();

                logIdsService.AppendRealAccessLog(
                    ip,
                    context.Request.Method,
                    rawTarget,
                    context.Request.Protocol,
                    context.Response.StatusCode,
                    sw.ElapsedMilliseconds,
                    userAgent,
                    xff,
                    via);
            }
            catch
            {
                // Logging failure must never break request handling.
            }
        }
    }

    private static bool ShouldIgnore(string path)
    {
        foreach (var prefix in IgnoredPrefixes)
        {
            if (path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }
        return false;
    }
}
