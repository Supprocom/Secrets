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
        if (Environment.GetEnvironmentVariable(SecondProcess.Variable) is { } task)
            Environment.Exit(SecondProcess.RunAsync(task).GetAwaiter().GetResult());
    }
}

namespace Supprocom.Secrets.Tests
{
    /// <summary>The one way to run a piece of our code in a second process: a task in a variable, and a mode that names it.</summary>
    internal static class SecondProcess
    {
        internal const string Variable = "SUPPROCOM_TEST_SECOND_PROCESS";
        internal const int Saves = 8;

        internal sealed record TaskPayload(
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
            string? Value = null,
            string? Values = null);

        public static Process Start(string app, string values, string go, string name, string secret) =>
            Start(
                new TaskPayload("two-savers", app, InstallationKeys.DataFolder(), GoFile: go, Key: name, Value: secret, Values: values),
                environment: null,
                readOutput: false);

        /// <summary>A variable with the value null is taken away from the process.</summary>
        internal static Process Start(TaskPayload payload, IEnumerable<KeyValuePair<string, string?>>? environment, bool readOutput)
        {
            string assembly = typeof(SecondProcess).Assembly.Location;
            var start = new ProcessStartInfo(Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") ?? "dotnet")
            {
                RedirectStandardOutput = readOutput,
                RedirectStandardError = true
            };
            start.ArgumentList.Add(assembly);
            start.Environment["DOTNET_STARTUP_HOOKS"] = assembly;
            foreach ((string name, string? value) in environment ?? [])
            {
                if (value is null)
                    start.Environment.Remove(name);
                else
                    start.Environment[name] = value;
            }
            start.Environment[Variable] = JsonSerializer.Serialize(payload);
            return Process.Start(start)!;
        }

        public static async Task<int> RunAsync(string json)
        {
            TaskPayload payload = JsonSerializer.Deserialize<TaskPayload>(json)
                ?? throw new InvalidOperationException("Invalid second process payload.");

            // Only the key changes run as if on a machine that is no container.
            if (payload.Mode != "two-savers")
                InstallationKeys.ContainerMarkers = [];
            // The tests keep their keys in a folder of their own, and on Windows no variable hands it over.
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
                case "two-savers":
                {
                    IConfigurationRoot shared = new ConfigurationBuilder()
                        .AddSupprocomSecretsProvider(new FolderStore(payload.Values!))
                        .AddSupprocomSecrets(options)
                        .Build();
                    await WaitForFileAsync(payload.GoFile!, TimeSpan.FromMinutes(1));
                    for (int index = 0; index < Saves; index++)
                        await shared.SaveSecretAsync($"{payload.Key}:{index}", $"{payload.Value}-{payload.Key}-{index}");
                    return 0;
                }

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
                    throw new InvalidOperationException($"Unknown second process mode '{payload.Mode}'.");
            }
        }

        private static async Task WaitForFileAsync(string path, TimeSpan timeout)
        {
            // A limit, so that no process stays behind when the test ends without the file.
            var waited = Stopwatch.StartNew();
            while (!File.Exists(path) && waited.Elapsed < timeout)
                await Task.Delay(5);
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
        internal sealed record ProcessOutcome(int ExitCode, string StandardOutput, string StandardError);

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
            Start(new SecondProcess.TaskPayload("kill-at", app, dataFolder, KeyPath: keyPath, Step: step));

        public static Process StartSaveLoop(string app, string dataFolder, string goFile, int count, string prefix) =>
            Start(new SecondProcess.TaskPayload("save-loop", app, dataFolder, GoFile: goFile, Count: count, Prefix: prefix));

        public static async Task<ProcessOutcome> RunStartReportAsync(
            string app, string dataFolder, string? keyPath = null, string? envName = null,
            IReadOnlyDictionary<string, string?>? extraEnv = null, TimeSpan? timeout = null)
        {
            using Process process = Start(
                new SecondProcess.TaskPayload("start-report", app, dataFolder, KeyPath: keyPath, EnvName: envName),
                extraEnv);
            return await WaitAsync(process, timeout).ConfigureAwait(false);
        }

        public static Process StartHoldSave(
            string app, string dataFolder, string readyFile, string goFile, string key, string value,
            IReadOnlyDictionary<string, string?>? extraEnv = null) =>
            Start(
                new SecondProcess.TaskPayload("hold-save", app, dataFolder, GoFile: goFile, ReadyFile: readyFile, Key: key, Value: value),
                extraEnv);

        public static Task<ProcessOutcome> WaitAsync(Process process, TimeSpan? timeout = null) =>
            Task.Run(() =>
            {
                TestProcess.ProcessResult result = TestProcess.Wait(process, timeout ?? TimeSpan.FromMinutes(2));
                return new ProcessOutcome(result.ExitCode, result.StandardOutput, result.StandardError);
            });

        private static Process Start(SecondProcess.TaskPayload payload, IReadOnlyDictionary<string, string?>? extraEnv = null)
        {
            // Variables of the test's own machine don't reach the process; what the test names does.
            IEnumerable<KeyValuePair<string, string?>> environment =
                ClearedEnvironmentVariables.Select(name => KeyValuePair.Create(name, (string?)null));
            if (extraEnv is not null)
                environment = environment.Concat(extraEnv);
            return SecondProcess.Start(payload, environment, readOutput: true);
        }
    }
}
