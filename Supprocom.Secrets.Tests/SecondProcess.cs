using System.Diagnostics;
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
}
