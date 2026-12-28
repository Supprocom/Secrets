using System.Runtime.CompilerServices;

namespace Supprocom.Secrets.Tests;

/// <summary>Terminates the test process unconditionally if the suite runs past 30 minutes.</summary>
internal static class TestSuiteTimeLimit
{
    private static readonly TimeSpan Limit = TimeSpan.FromMinutes(30);
    private static Timer? _timer;

    // Deliberately hardcoded with no environment variable, setting, or override so nothing can raise or disable it.
    [ModuleInitializer]
    internal static void Start()
    {
        _timer = new Timer(
            callback: static _ =>
            {
                var message = $"CRITICAL ERROR: Supprocom.Secrets.Tests exceeded the 30-minute test suite time limit ({Limit}) and was terminated.";
                Environment.FailFast(message);
            },
            state: null,
            dueTime: Limit,
            period: Timeout.InfiniteTimeSpan);
    }
}
