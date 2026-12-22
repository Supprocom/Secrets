using NUnit.Framework;

namespace Supprocom.Secrets.Tests;

/// <summary>Gives the tests a user data folder of their own, so that no key reaches the real one.</summary>
[SetUpFixture]
public sealed class TestDataHome
{
    private string _path = "";
    private string? _previous;

    [OneTimeSetUp]
    public void Create()
    {
        _previous = Environment.GetEnvironmentVariable("XDG_DATA_HOME");
        _path = Directory.CreateTempSubdirectory("supprocom-data-").FullName;
        Environment.SetEnvironmentVariable("XDG_DATA_HOME", _path);
        if (OperatingSystem.IsWindows())
            InstallationKeys.DataFolder = () => Environment.GetEnvironmentVariable("XDG_DATA_HOME")!;
    }

    [OneTimeTearDown]
    public void Delete()
    {
        Environment.SetEnvironmentVariable("XDG_DATA_HOME", _previous);
        Directory.Delete(_path, recursive: true);
    }
}
