using NUnit.Framework;
using System.Security.Cryptography;
using System.Text.Json;
using Supprocom.Secrets;

namespace Supprocom.Secrets.Tests;

[TestFixture]
public sealed class EnvGrammarPrototypeTests
{
    private const string Pem = "-----BEGIN PRIVATE KEY-----\nTUFERS1VUC1OT1QtQS1LRVk=\n-----END PRIVATE KEY-----";

    private static string Read(string text, string key = "KEY") => SecretDocumentParser.Parse(text, "x.env").Values[key];
    private static string Code(string text) => Assert.Throws<SupprocomSecretsException>(() => SecretDocumentParser.Parse(text, "x.env"))!.Code;

    [TestCase("KEY='abc def'", "abc def")]
    [TestCase("KEY=abc # comment", "abc")]
    [TestCase("KEY=abc#def", "abc#def")]
    [TestCase("KEY=\"abc\" # comment", "abc")]
    [TestCase("KEY='abc' # comment", "abc")]
    [TestCase("KEY=\"abc # def\"", "abc # def")]
    [TestCase("export KEY=abc", "abc")]
    [TestCase("exported=1\nKEY=abc", "abc")]
    [TestCase("KEY=\"C:\\Users\\me\"", "C:\\Users\\me")]
    [TestCase("KEY='C:\\new\\temp'", "C:\\new\\temp")]
    [TestCase("KEY=\"a\\$b\"", "a$b")]
    [TestCase("KEY=pa$$word", "pa$$word")]
    [TestCase("KEY=\"pa$word\"", "pa$word")]
    [TestCase("KEY=${HOST}.local", "${HOST}.local")]
    [TestCase("KEY='Let\\'s'", "Let's")]
    [TestCase("KEY='{\"a\":\"b\"}'", "{\"a\":\"b\"}")]
    [TestCase("KEY=\"a\\u002Bb\\nc\"", "a+b\nc")]
    [TestCase("KEY=Server=db;Password=p#w;Database=x", "Server=db;Password=p#w;Database=x")]
    [TestCase("\uFEFFKEY=abc", "abc")]
    [TestCase("KEY= # only a comment", "")]
    [TestCase("KEY=\"" + Pem + "\"\nNEXT=1", Pem)]
    [TestCase("KEY='" + Pem + "' # key\nNEXT=1", Pem)]
    public void OrdinaryEnvValuesReadAsOtherToolsReadThem(string text, string expected)
    {
        Assert.That(Read(text), Is.EqualTo(expected));
        Assert.That(Read(text.Replace("\n", "\r\n")), Is.EqualTo(expected));
    }

    [TestCase("KEY=\"abc\"def", "InvalidQuotedValue")]
    [TestCase("KEY=\"abc\nNEXT=1", "InvalidQuotedValue")]
    [TestCase("KEY", "InvalidDotenvAssignment")]
    [TestCase("KEY=1\nkey=2", "DuplicateDotenvKey")]
    public void AmbiguousLinesAreRefused(string text, string code) => Assert.That(Code(text), Is.EqualTo(code));

    [Test]
    public void ErrorsNeverPrintLineContent()
    {
        foreach (string text in new[] { "TOKEN='a\n", "A=1\nU0VDUkVU/c2VjcmV0==", "SECRET words here", "SECRET+x=\"y\"", "K=\"SECRET\"SECRET" })
        {
            string message = Assert.Throws<SupprocomSecretsException>(() => SecretDocumentParser.Parse(text, "x.env"))!.Message;
            Assert.That(message, Does.Not.Contain("SECRET").And.Not.Contain("U0VD"));
        }
    }

    [Test]
    public void EveryFileWrittenByVersion017ReadsTheSame()
    {
        string folder = Environment.GetEnvironmentVariable("SUPPROCOM_017_FILES") ?? throw new InvalidOperationException("SUPPROCOM_017_FILES is not set.");
        int count = 0;
        foreach (string file in Directory.GetFiles(folder, "*.env"))
        {
            var expected = JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(Path.ChangeExtension(file, ".json")))!;
            Dictionary<string, string> actual = SecretDocumentParser.Parse(File.ReadAllText(file), file).Values;
            Assert.That(actual, Is.EquivalentTo(expected), file);
            count += expected.Count;
        }

        TestContext.Out.WriteLine($"{count} values compared");
        Assert.That(count, Is.GreaterThan(0));
    }

    [Test]
    public void WrittenValuesRoundTrip()
    {
        var random = new Random(1);
        const string alphabet = "ab \\\"'$`#\n\r\t={}:/uš€n0";
        for (int run = 0; run < 100_000; run++)
        {
            string value = string.Concat(Enumerable.Range(0, random.Next(12)).Select(_ => alphabet[random.Next(alphabet.Length)]));
            Assert.That(Read($"KEY={EnvGrammar.WriteValue(value)}\nNEXT=1"), Is.EqualTo(value), value);
        }
    }

    [Test]
    public void AnEditKeepsCommentsAndOrder()
    {
        const string before = "# Payment provider\nZ_KEY='old\nvalue' # rotate monthly\n\n# Mail\nA_KEY=2\n";
        Assert.That(SecretDocumentEditor.Set(before, "x", "Z_KEY", "p&w"), Is.EqualTo("# Payment provider\nZ_KEY=\"p&w\"\n\n# Mail\nA_KEY=2\n"));
        Assert.That(SecretDocumentEditor.Set(before, "x", "New:Key", "1"), Is.EqualTo(before + "New__Key=\"1\"\n"));
        Assert.That(SecretDocumentEditor.Set(before, "x", "A_KEY", null), Does.EndWith("# Mail\n"));
    }

    [Test]
    public void EncryptedValuesKeepTheFileReadableAndRefuseTampering()
    {
        byte[] oldKey = RandomNumberGenerator.GetBytes(32), newKey = RandomNumberGenerator.GetBytes(32);
        const string plain = "# Mail server\nSMTP__USER=robot\nSMTP__PASSWORD='FAKE-p$ss'\n";
        string file = EnvValueCipher.Protect(plain, "x", [oldKey]);
        TestContext.Out.WriteLine(file);
        Assert.That(file, Does.StartWith("# Mail server\nSMTP__USER=\"encrypted:v1:").And.Not.Contain("FAKE").And.Not.Contain("robot"));
        Assert.That(EnvValueCipher.Protect(file, "x", [oldKey]), Is.EqualTo(file), "nothing to do on the second start");

        // An administrator types a new value over the encrypted one.
        string edited = SecretDocumentEditor.Set(file, "x", "SMTP:PASSWORD", "typed-by-hand");
        string again = EnvValueCipher.Protect(edited, "x", [oldKey]);
        Assert.That(again, Does.Not.Contain("typed-by-hand"));
        Assert.That(EnvValueCipher.Decrypt("SMTP:PASSWORD", Read(again, "SMTP:PASSWORD"), [oldKey]), Is.EqualTo("typed-by-hand"));

        // Rotation: the new key writes, the old one still reads until every value is rewritten.
        string rotated = EnvValueCipher.Protect(file, "x", [newKey, oldKey]);
        Assert.That(EnvValueCipher.Decrypt("SMTP:PASSWORD", Read(rotated, "SMTP:PASSWORD"), [newKey]), Is.EqualTo("FAKE-p$ss"));
        Assert.That(Assert.Throws<SupprocomSecretsException>(() => EnvValueCipher.Decrypt("SMTP:PASSWORD", Read(rotated, "SMTP:PASSWORD"), [oldKey]))!.Code, Is.EqualTo("ValueKeyUnavailable"));

        // A ciphertext moved to another name, or changed, is refused.
        string user = Read(file, "SMTP:USER");
        Assert.That(Assert.Throws<SupprocomSecretsException>(() => EnvValueCipher.Decrypt("SMTP:PASSWORD", user, [oldKey]))!.Code, Is.EqualTo("ValueAuthenticationFailed"));
        string changed = user[..^6] + (user[^6] == 'A' ? 'B' : 'A') + user[^5..];
        Assert.That(Assert.Throws<SupprocomSecretsException>(() => EnvValueCipher.Decrypt("SMTP:USER", changed, [oldKey]))!.Code, Is.EqualTo("ValueAuthenticationFailed"));
    }
}
