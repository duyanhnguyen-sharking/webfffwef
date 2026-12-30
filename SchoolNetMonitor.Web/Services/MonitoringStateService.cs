using System.Diagnostics;
using SchoolNetMonitor.Web.Models;

namespace SchoolNetMonitor.Web.Services;

public class MonitoringStateService
{
    private readonly object _metricsLock = new();
    private volatile bool _autoScanEnabled = true;

    public event Action<DashboardSnapshotDto>? OnSnapshotUpdated;

    public void PublishSnapshot(DashboardSnapshotDto snapshot)
    {
        var handlers = OnSnapshotUpdated;
        if (handlers == null) return;
        foreach (var del in handlers.GetInvocationList())
        {
            try
            {
                ((Action<DashboardSnapshotDto>)del).Invoke(snapshot);
            }
            catch
            {
                // Ignore disconnected Blazor circuit listeners
            }
        }
    }

    private DateTime _lastCpuSampleUtc = DateTime.UtcNow;
    private TimeSpan _lastTotalCpu = Process.GetCurrentProcess().TotalProcessorTime;
    private double _lastCpuPercent;
    private double _lastMemoryMb;
    private double _lastCycleDurationMs;
    private int _totalCyclesRun;

    public bool AutoScanEnabled
    {
        get => _autoScanEnabled;
        set => _autoScanEnabled = value;
    }

    public void RecordCyclePerformance(double cycleDurationMs)
    {
        var proc = Process.GetCurrentProcess();
        var now = DateTime.UtcNow;
        var totalCpu = proc.TotalProcessorTime;
        var memMb = Math.Round(proc.WorkingSet64 / (1024.0 * 1024.0), 1);

        lock (_metricsLock)
        {
            var elapsedWallMs = (now - _lastCpuSampleUtc).TotalMilliseconds;
            if (elapsedWallMs >= 500)
            {
                var usedCpuMs = (totalCpu - _lastTotalCpu).TotalMilliseconds;
                var pct = (usedCpuMs / (elapsedWallMs * Environment.ProcessorCount)) * 100.0;
                _lastCpuPercent = Math.Round(Math.Clamp(pct, 0, 100), 2);
                _lastCpuSampleUtc = now;
                _lastTotalCpu = totalCpu;
            }

            _lastMemoryMb = memMb;
            _lastCycleDurationMs = Math.Round(cycleDurationMs, 1);
            _totalCyclesRun++;
        }
    }

    public (double CpuPercent, double MemoryMb, double LastCycleMs, int TotalCycles) GetRuntimeMetrics()
    {
        var proc = Process.GetCurrentProcess();
        var memMb = Math.Round(proc.WorkingSet64 / (1024.0 * 1024.0), 1);

        lock (_metricsLock)
        {
            if (_lastMemoryMb <= 0)
            {
                _lastMemoryMb = memMb;
            }

            return (_lastCpuPercent, _lastMemoryMb, _lastCycleDurationMs, _totalCyclesRun);
        }
    }
}
