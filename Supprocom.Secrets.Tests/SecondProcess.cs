using System.Diagnostics;
using System.Text.Json;
using Microsoft.Extensions.Configuration;
using Supprocom.Secrets;
using Supprocom.Secrets.Tests;

/// <summary>
/// Runs as a startup hook of another process of this test assembly, so that two real processes can save at once. The
/// runtime wants this name, without a namespace.
/// </summary>
internal static class StartupHook
{
    public static void Initialize()
    {
        if (Environment.GetEnvironmentVariable(KeyChangeProcess.Variable) is { } keyTask)
        {
            int exitCode = KeyChangeProcess.RunAsync(keyTask).GetAwaiter().GetResult();
            Environment.Exit(exitCode);
        }
        if (Environment.GetEnvironmentVariable(SecondProcess.Variable) is not { } task)
            return;
        string[] parts = task.Split('|');
        // The tests keep their keys in a folder of their own, and on Windows no variable hands it over.
        InstallationKeys.DataFolder = () => parts[5];
        SecondProcess.RunAsync(parts[0], parts[1], parts[2], parts[3], parts[4]).GetAwaiter().GetResult();
        Environment.Exit(0);
    }
}

namespace Supprocom.Secrets.Tests
{
    internal static class SecondProcess
    {
        internal const string Variable = "SUPPROCOM_TEST_SECOND_PROCESS";
        internal const int Saves = 8;

        public static Process Start(string app, string values, string go, string name, string secret)
        {
            string assembly = typeof(SecondProcess).Assembly.Location;
            var start = new ProcessStartInfo(Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") ?? "dotnet")
            {
                RedirectStandardError = true
            };
            start.ArgumentList.Add(assembly);
            start.Environment["DOTNET_STARTUP_HOOKS"] = assembly;
            start.Environment[Variable] = string.Join('|', app, values, go, name, secret, InstallationKeys.DataFolder());
            return Process.Start(start)!;
        }

        public static async Task RunAsync(string app, string values, string go, string name, string secret)
        {
            var options = new SupprocomSecretsOptions { OnNotice = _ => { }, EnvironmentName = "Production" };
            options.File.Directory = app;
            IConfigurationRoot configuration = new ConfigurationBuilder()
                .AddSupprocomSecretsProvider(new FolderStore(values))
                .AddSupprocomSecrets(options)
                .Build();
            // A limit, so that no process stays behind when the test ends without the file.
            var waited = Stopwatch.StartNew();
            while (!File.Exists(go) && waited.Elapsed < TimeSpan.FromMinutes(1))
                await Task.Delay(5);
            for (int index = 0; index < Saves; index++)
                await configuration.SaveSecretAsync($"{name}:{index}", $"{secret}-{name}-{index}");
        }
    }

    /// <summary>A store that two processes share: one file for each setting.</summary>
    internal sealed class FolderStore(string folder) : ISecretStoreProvider, ISecretStore
    {
        public string Scheme => "made-up-store";

        public Task<ISecretStore> OpenAsync(Uri source, CancellationToken cancellationToken = default) => Task.FromResult<ISecretStore>(this);

        public Task<IReadOnlyDictionary<string, string>> LoadAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyDictionary<string, string>>(Directory.GetFiles(folder, "*.value")
                .ToDictionary(file => Path.GetFileNameWithoutExtension(file).Replace('.', ':'), File.ReadAllText));

        public Task SetAsync(string key, string value, CancellationToken cancellationToken = default)
        {
            string file = Path.Combine(folder, key.Replace(':', '.') + ".value");
            File.WriteAllText(file + ".new", value);
            File.Move(file + ".new", file, overwrite: true);
            return Task.CompletedTask;
        }

        public Task DeleteAsync(string key, CancellationToken cancellationToken = default)
        {
            File.Delete(Path.Combine(folder, key.Replace(':', '.') + ".value"));
            return Task.CompletedTask;
        }
    }

    internal static class KeyChangeProcess
    {
        internal const string Variable = "SUPPROCOM_TEST_KEY_CHANGE_PROCESS";
        internal sealed record ProcessOutcome(int ExitCode, string StandardOutput, string StandardError);
        private sealed record TaskPayload(
            string Mode,
            string App,
            string DataFolder,
            string? KeyPath = null,
            string? Step = null,
            string? GoFile = null,
            string? ReadyFile = null,
            int Count = 0,
            string? Prefix = null,
            string? EnvName = null,
            string? Key = null,
            string? Value = null);

        private static readonly string[] ClearedEnvironmentVariables =
        [
            "DOTNET_ENVIRONMENT",
            "ASPNETCORE_ENVIRONMENT",
            "DOTNET_RUNNING_IN_CONTAINER",
            "KUBERNETES_SERVICE_HOST",
            "STATE_DIRECTORY",
            "SUPPROCOM_SECRET_SOURCE",
            "SUPPROCOM_SECRETS_KEY",
            "SUPPROCOM_SECRETS_OTHER_KEY"
        ];

        public static Process StartKillAt(string app, string dataFolder, string? keyPath, string step) =>
            Start(new TaskPayload("kill-at", app, dataFolder, KeyPath: keyPath, Step: step));

        public static Process StartSaveLoop(string app, string dataFolder, string goFile, int count, string prefix) =>
            Start(new TaskPayload("save-loop", app, dataFolder, GoFile: goFile, Count: count, Prefix: prefix));

        public static async Task<ProcessOutcome> RunStartReportAsync(
            string app, string dataFolder, string? keyPath = null, string? envName = null,
            IReadOnlyDictionary<string, string?>? extraEnv = null, TimeSpan? timeout = null)
        {
            using Process process = Start(
                new TaskPayload("start-report", app, dataFolder, KeyPath: keyPath, EnvName: envName),
                extraEnv);
            return await WaitAsync(process, timeout).ConfigureAwait(false);
        }

        public static Process StartHoldSave(
            string app, string dataFolder, string readyFile, string goFile, string key, string value,
            IReadOnlyDictionary<string, string?>? extraEnv = null) =>
            Start(
                new TaskPayload("hold-save", app, dataFolder, GoFile: goFile, ReadyFile: readyFile, Key: key, Value: value),
                extraEnv);

        public static async Task<ProcessOutcome> WaitAsync(Process process, TimeSpan? timeout = null)
        {
            TimeSpan effectiveTimeout = timeout ?? TimeSpan.FromMinutes(2);
            Task<string> stdoutTask = process.StandardOutput.ReadToEndAsync();
            Task<string> stderrTask = process.StandardError.ReadToEndAsync();
            using var cts = new CancellationTokenSource(effectiveTimeout);
            try
            {
                await process.WaitForExitAsync(cts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cts.IsCancellationRequested)
            {
                try
                {
                    process.Kill(entireProcessTree: true);
                }
                catch (InvalidOperationException)
                {
                }
                throw new TimeoutException($"Key-change helper process did not exit within {effectiveTimeout}.");
            }

            string stdout = await stdoutTask.ConfigureAwait(false);
            string stderr = await stderrTask.ConfigureAwait(false);
            return new ProcessOutcome(process.ExitCode, stdout, stderr);
        }

        internal static async Task<int> RunAsync(string json)
        {
            TaskPayload payload = JsonSerializer.Deserialize<TaskPayload>(json)
                ?? throw new InvalidOperationException("Invalid key-change process payload.");

            InstallationKeys.ContainerMarkers = [];
            InstallationKeys.DataFolder = () => payload.DataFolder;

            var options = new SupprocomSecretsOptions
            {
                EnvironmentName = payload.EnvName ?? "Production",
                OnNotice = _ => { }
            };
            options.File.Directory = payload.App;
            options.File.InstallationKeyPath = payload.KeyPath;

            switch (payload.Mode)
            {
                case "kill-at":
                    SecretFileRuntime.BeforeChangeKeyStepHook = s =>
                    {
                        if (s == payload.Step)
                            Process.GetCurrentProcess().Kill();
                    };
                    await new SupprocomSecretFileStore(options).ChangeKeyAsync();
                    return 0;

                case "save-loop":
                    await WaitForFileAsync(payload.GoFile!, TimeSpan.FromMinutes(2));
                    for (int i = 0; i < payload.Count; i++)
                        await new SupprocomSecretFileStore(options).SetAsync($"{payload.Prefix}{i}", $"val-{i}");
                    return 0;

                case "start-report":
                    options.OnNotice = n => Console.WriteLine($"NOTICE|{n.Code}");
                    try
                    {
                        IConfiguration cfg = new ConfigurationBuilder().AddSupprocomSecrets(options).Build();
                        foreach (KeyValuePair<string, string?> item in cfg.AsEnumerable())
                        {
                            if (item.Value is not null)
                                Console.WriteLine($"VALUE|{item.Key}={item.Value}");
                        }
                        return 0;
                    }
                    catch (SupprocomSecretsException ex)
                    {
                        Console.WriteLine($"ERROR|{ex.Code}|{ex.Message}");
                        return 2;
                    }

                case "hold-save":
                {
                    IConfiguration cfg = new ConfigurationBuilder().AddSupprocomSecrets(options).Build();
                    await File.WriteAllTextAsync(payload.ReadyFile!, string.Empty);
                    await WaitForFileAsync(payload.GoFile!, TimeSpan.FromMinutes(2));
                    try
                    {
                        await cfg.SaveSecretAsync(payload.Key!, payload.Value!);
                        Console.WriteLine("SAVED");
                        return 0;
                    }
                    catch (SupprocomSecretsException ex)
                    {
                        Console.WriteLine($"ERROR|{ex.Code}|{ex.Message}");
                        return 2;
                    }
                }

                default:
                    throw new InvalidOperationException($"Unknown key-change process mode '{payload.Mode}'.");
            }
        }

        private static Process Start(TaskPayload payload, IReadOnlyDictionary<string, string?>? extraEnv = null)
        {
            string assembly = typeof(SecondProcess).Assembly.Location;
            var start = new ProcessStartInfo(Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") ?? "dotnet")
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false
            };
            start.ArgumentList.Add(assembly);
            start.Environment["DOTNET_STARTUP_HOOKS"] = assembly;
            foreach (string name in ClearedEnvironmentVariables)
                start.Environment.Remove(name);
            if (extraEnv is not null)
            {
                foreach ((string name, string? value) in extraEnv)
                {
                    if (value is null)
                        start.Environment.Remove(name);
                    else
                        start.Environment[name] = value;
                }
            }
            start.Environment[Variable] = JsonSerializer.Serialize(payload);
            return Process.Start(start)!;
        }

        private static async Task WaitForFileAsync(string path, TimeSpan timeout)
        {
            var waited = Stopwatch.StartNew();
            while (!File.Exists(path) && waited.Elapsed < timeout)
                await Task.Delay(5);
        }
    }
}
