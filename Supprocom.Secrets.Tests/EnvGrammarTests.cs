using NUnit.Framework;
using System.Security.Cryptography;
using Supprocom.Secrets;

namespace Supprocom.Secrets.Tests;

[TestFixture]
[Parallelizable(ParallelScope.All)]
public sealed class EnvGrammarTests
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
        const string before = "# Payment provider\nexport Z_KEY = 'old\nvalue' # rotate monthly\n\n# Mail\nA_KEY=2\n";
        Assert.That(SecretDocumentEditor.Set(before, "x", "Z_KEY", "p&w"), Is.EqualTo("# Payment provider\nexport Z_KEY = \"p&w\" # rotate monthly\n\n# Mail\nA_KEY=2\n"));
        Assert.That(SecretDocumentEditor.Set(before, "x", "New:Key", "1"), Is.EqualTo(before + "New__Key=\"1\"\n"));
        Assert.That(SecretDocumentEditor.Set(before, "x", "A_KEY", null), Does.EndWith("# Mail\n"));
        Assert.That(Read(SecretDocumentEditor.Set("KEY= # empty", "x", "KEY", "v")), Is.EqualTo("v"));
        Assert.That(Read(SecretDocumentEditor.Set("A=1\rKEY=2\rB=3", "x", "KEY", "v")), Is.EqualTo("v"));
    }

    [Test]
    public void AnEncryptedValueOpensOnlyUnderItsOwnNameAndKey()
    {
        byte[] key = RandomNumberGenerator.GetBytes(32);
        string sealedValue = EnvValueCipher.Encrypt("SMTP:PASSWORD", "made-up", key);
        Assert.That(EnvValueCipher.Decrypt("smtp:password", sealedValue, key), Is.EqualTo("made-up"));

        string changed = sealedValue[..^6] + (sealedValue[^6] == 'A' ? 'B' : 'A') + sealedValue[^5..];
        string Failure(string name, string value, byte[] with) =>
            Assert.Throws<SupprocomSecretsException>(() => EnvValueCipher.Decrypt(name, value, with))!.Code;
        Assert.That(Failure("SMTP:USER", sealedValue, key), Is.EqualTo("ValueAuthenticationFailed"));
        Assert.That(Failure("SMTP:PASSWORD", changed, key), Is.EqualTo("ValueAuthenticationFailed"));
        Assert.That(Failure("SMTP:PASSWORD", "encrypted:v1:typo", key), Is.EqualTo("ValueAuthenticationFailed"));
        Assert.That(Failure("SMTP:PASSWORD", sealedValue, RandomNumberGenerator.GetBytes(32)), Is.EqualTo("ValueKeyUnavailable"));
    }
}
