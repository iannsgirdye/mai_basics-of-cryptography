using CP.Cryptography;
using NUnit.Framework;

namespace CP.Tests;

public class FileCipherTests
{
    private string _folder = null!;

    private string PathFor(string name) => Path.Combine(_folder, name);

    [SetUp]
    public void SetUp() => _folder = Directory.CreateTempSubdirectory("cp32-").FullName;

    [TearDown]
    public void TearDown() => Directory.Delete(_folder, recursive: true);

    public static IEnumerable<TestCaseData> Sizes()
    {
        foreach (var (kind, keyLength) in new[]
        {
            (CipherKind.Rc5, 16), (CipherKind.Serpent, 16), (CipherKind.Serpent, 24), (CipherKind.Serpent, 32)
        })
        {
            int size = kind == CipherKind.Rc5 ? 8 : 16;

            foreach (int length in new[] { 0, 1, size - 1, size, size + 1, 2 * size, 4097, 65535, 65536, 65537, 131075 })
            {
                yield return new TestCaseData(kind, keyLength, length);
            }
        }
    }

    [TestCaseSource(nameof(Sizes))]
    public async Task RecoverBytesAndCheckSize(CipherKind kind, int keyLength, int length)
    {
        int size = kind == CipherKind.Rc5 ? 8 : 16;
        var key = new byte[keyLength];
        var plain = new byte[length];
        var random = new Random(32);
        random.NextBytes(key);
        random.NextBytes(plain);

        if (length > 0)
        {
            plain[^1] = 0;
        }

        await File.WriteAllBytesAsync(PathFor("input"), plain);
        await FileCipher.EncryptAsync(PathFor("input"), PathFor("pack"), kind, key);
        var header = await FileCipher.InspectAsync(PathFor("pack"));

        Assert.That(header, Is.EqualTo(new FileParameters(kind, keyLength, length)));
        Assert.That(new FileInfo(PathFor("pack")).Length, Is.EqualTo(64 + size + (length / size + 1) * size));

        await FileCipher.DecryptAsync(PathFor("pack"), PathFor("copy"), key);
        Assert.That(await File.ReadAllBytesAsync(PathFor("copy")), Is.EqualTo(plain));
    }

    [TestCase(0)]
    [TestCase(4)]
    [TestCase(5)]
    [TestCase(6)]
    [TestCase(7)]
    [TestCase(8)]
    [TestCase(16)]
    [TestCase(32)]
    [TestCase(48)]
    [TestCase(80)]
    public async Task RejectChange(int position)
    {
        var key = new byte[16];
        await File.WriteAllBytesAsync(PathFor("input"), new byte[17]);
        await FileCipher.EncryptAsync(PathFor("input"), PathFor("pack"), CipherKind.Serpent, key);
        var data = await File.ReadAllBytesAsync(PathFor("pack"));
        data[position] ^= 1;
        await File.WriteAllBytesAsync(PathFor("pack"), data);

        Assert.ThrowsAsync<InvalidDataException>(() => FileCipher.DecryptAsync(PathFor("pack"), PathFor("copy"), key));
        Assert.That(File.Exists(PathFor("copy")), Is.False);
    }

    [TestCase(CipherKind.Rc5)]
    [TestCase(CipherKind.Serpent)]
    public async Task UniqueContainersAndNoOverwrite(CipherKind kind)
    {
        byte[] key = new byte[16];
        await File.WriteAllTextAsync(PathFor("input"), "Данные");
        await File.WriteAllTextAsync(PathFor("copy"), "Содержимое");
        await FileCipher.EncryptAsync(PathFor("input"), PathFor("a"), kind, key);
        await FileCipher.EncryptAsync(PathFor("input"), PathFor("b"), kind, key);

        Assert.That(File.ReadAllBytes(PathFor("a")), Is.Not.EqualTo(File.ReadAllBytes(PathFor("b"))));
        Assert.ThrowsAsync<IOException>(() => FileCipher.DecryptAsync(PathFor("a"), PathFor("copy"), key));
        key[0] ^= 1;
        Assert.ThrowsAsync<InvalidDataException>(() => FileCipher.DecryptAsync(PathFor("a"), PathFor("copy"), key));
        Assert.That(await File.ReadAllTextAsync(PathFor("copy")), Is.EqualTo("Содержимое"));
        Assert.That(Directory.GetFiles(_folder), Has.Length.EqualTo(4));
    }

    [Test]
    public async Task IncompleteOrCancelled()
    {
        await File.WriteAllBytesAsync(PathFor("input"), new byte[12]);
        var key = new byte[16];

        Assert.ThrowsAsync<EndOfStreamException>(() => FileCipher.DecryptAsync(PathFor("input"), PathFor("copy"), key));
        Assert.CatchAsync<OperationCanceledException>(() => FileCipher.EncryptAsync(PathFor("input"),
            PathFor("copy"), CipherKind.Serpent, key, new CancellationToken(true)));
        Assert.That(Directory.GetFiles(_folder), Has.Length.EqualTo(1));
    }
}
