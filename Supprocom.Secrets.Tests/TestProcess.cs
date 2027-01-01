using System.Diagnostics;
using NUnit.Framework;

namespace Supprocom.Secrets.Tests;

/// <summary>Runs another program for a test, reads both of its outputs and ends it after a limit.</summary>
internal static class TestProcess
{
    internal sealed record ProcessResult(int ExitCode, string StandardOutput, string StandardError)
    {
        public string CombinedOutput => StandardOutput + Environment.NewLine + StandardError;
    }

    internal static ProcessResult Run(
        string fileName, string arguments, string directory, int? expectedExitCode = null,
        IReadOnlyDictionary<string, string>? environment = null, TimeSpan? limit = null) =>
        Run(new ProcessStartInfo(fileName, arguments), directory, expectedExitCode, environment, limit);

    internal static ProcessResult Run(
        string fileName, IReadOnlyList<string> arguments, string directory, int? expectedExitCode = null,
        IReadOnlyDictionary<string, string>? environment = null, TimeSpan? limit = null) =>
        Run(new ProcessStartInfo(fileName, arguments), directory, expectedExitCode, environment, limit);

    /// <summary>Waits for a started program. Over the limit, it and everything that it started are killed.</summary>
    internal static ProcessResult Wait(Process process, TimeSpan limit)
    {
        ProcessStartInfo start = process.StartInfo;
        string command = $"{start.FileName} {start.Arguments}{string.Join(' ', start.ArgumentList)}";
        Task<string> output = process.StandardOutput.ReadToEndAsync();
        Task<string> error = process.StandardError.ReadToEndAsync();
        if (!process.WaitForExit(limit))
        {
            try
            {
                process.Kill(entireProcessTree: true);
            }
            catch (InvalidOperationException)
            {
            }

            throw new TimeoutException($"Process '{command}' didn't finish within {limit.TotalSeconds:0.###} seconds.");
        }

        if (!Task.WaitAll([output, error], limit))
        {
            throw new TimeoutException(
                $"'{command}' ended, but its output is still open after {limit.TotalSeconds:0.###} seconds: a program that it started holds it.");
        }

        return new ProcessResult(process.ExitCode, output.Result, error.Result);
    }

    private static ProcessResult Run(
        ProcessStartInfo start, string directory, int? expectedExitCode, IReadOnlyDictionary<string, string>? environment, TimeSpan? limit)
    {
        start.WorkingDirectory = directory;
        start.RedirectStandardOutput = true;
        start.RedirectStandardError = true;
        start.UseShellExecute = false;
        start.CreateNoWindow = true;
        // A build's helper processes must end with it: what stays behind keeps the redirected output open.
        start.Environment["MSBUILDDISABLENODEREUSE"] = "1";
        start.Environment["UseSharedCompilation"] = "false";
        if (environment is not null)
        {
            foreach (KeyValuePair<string, string> item in environment)
                start.Environment[item.Key] = item.Value;
        }

        using var process = new Process { StartInfo = start };
        Assert.That(process.Start(), Is.True, $"Unable to start {start.FileName}.");
        ProcessResult result = Wait(process, limit ?? TimeSpan.FromMinutes(10));
        if (expectedExitCode.HasValue)
            Assert.That(result.ExitCode, Is.EqualTo(expectedExitCode.Value), result.CombinedOutput);
        return result;
    }
}
