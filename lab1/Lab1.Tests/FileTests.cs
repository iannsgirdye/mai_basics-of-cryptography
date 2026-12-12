using Lab1.Cryptography.Core;
using Lab1.Cryptography.Enums;
using Lab1.Cryptography.Interfaces;
using NUnit.Framework;

namespace Lab1.Tests;

public class FileTests
{
    private string _directory = null!;

    [SetUp] public void Setup() => _directory = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "Lab1Tests-" + Guid.NewGuid().ToString("N"))).FullName;

    [TearDown] public void Cleanup() => Directory.Delete(_directory, recursive: true);

    private string PathFor(string name) => Path.Combine(_directory, name);

    [TestCaseSource(typeof(ContextTests), nameof(ContextTests.Configurations))]
    public async Task FilesAcrossBufferBoundaries(bool deal, EncryptionMode mode, PaddingMode padding)
    {
        var context = ContextTests.Context(deal, mode, padding);

        foreach (int length in new[] { 0, 32, 64, 67, 521 })
        {
            var data = new byte[length];

            new Random(length).NextBytes(data);

            if (length > 0)
            {
                data[^1] = 0;
            }

            await File.WriteAllBytesAsync(PathFor("source.bin"), data);
            await context.EncryptAsync(PathFor("source.bin"), PathFor("encrypted.bin"));

            if (padding == PaddingMode.Zeros)
            {
                await context.DecryptAsync(PathFor("encrypted.bin"), PathFor("recovered.bin"), length);
            }
            else
            {
                await context.DecryptAsync(PathFor("encrypted.bin"), PathFor("recovered.bin"));
            }

            Assert.That(await File.ReadAllBytesAsync(PathFor("recovered.bin")), Is.EqualTo(data));

            var ciphertext = await File.ReadAllBytesAsync(PathFor("encrypted.bin"));

            Assert.That(padding == PaddingMode.Zeros ? await context.DecryptAsync(ciphertext, length)
                : await context.DecryptAsync(ciphertext), Is.EqualTo(data));

            if (padding != PaddingMode.ISO10126)
            {
                Assert.That(ciphertext, Is.EqualTo(await context.EncryptAsync(data)));
            }
        }
    }

    [TestCase(EncryptionMode.CFB)]
    [TestCase(EncryptionMode.OFB)]
    [TestCase(EncryptionMode.CTR)]
    [TestCase(EncryptionMode.RandomDelta)]
    public async Task UnpaddedFilesMatchArrays(EncryptionMode mode)
    {
        var context = ContextTests.Context(true, mode, PaddingMode.PKCS7, usePadding: false);
        var data = Enumerable.Range(0, 137).Select(i => (byte)i).ToArray();

        await File.WriteAllBytesAsync(PathFor("source"), data);
        await context.EncryptAsync(PathFor("source"), PathFor("encrypted"));
        Assert.That(await File.ReadAllBytesAsync(PathFor("encrypted")), Is.EqualTo(await context.EncryptAsync(data)));
        await context.DecryptAsync(PathFor("encrypted"), PathFor("recovered"));
        Assert.That(await File.ReadAllBytesAsync(PathFor("recovered")), Is.EqualTo(data));
    }

    [Test]
    public async Task FailedDecryptionPreservesDestinationAndCleansTemporaryFile()
    {
        var context = ContextTests.Context(false, EncryptionMode.CBC, PaddingMode.PKCS7);

        await File.WriteAllBytesAsync(PathFor("bad"), new byte[7]);

        byte[] marker = [42, 43];

        await File.WriteAllBytesAsync(PathFor("destination"), marker);
        Assert.ThrowsAsync<InvalidDataException>(async () => await context.DecryptAsync(PathFor("bad"), PathFor("destination")));
        Assert.That(await File.ReadAllBytesAsync(PathFor("destination")), Is.EqualTo(marker));
        Assert.ThrowsAsync<ArgumentException>(async () => await context.EncryptAsync(PathFor("bad"), PathFor("bad")));
        Assert.That(Directory.GetFiles(_directory, "*.tmp"), Is.Empty);

        var identity = new CipherContext(new IdentityCipher(), [0], EncryptionMode.ECB, PaddingMode.PKCS7);

        await File.WriteAllBytesAsync(PathFor("bad"), new byte[8]);
        Assert.ThrowsAsync<InvalidDataException>(async () => await identity.DecryptAsync(PathFor("bad"), PathFor("destination")));
        Assert.That(await File.ReadAllBytesAsync(PathFor("destination")), Is.EqualTo(marker));
        Assert.That(Directory.GetFiles(_directory, "*.tmp"), Is.Empty);
    }

    private sealed class IdentityCipher : ISymmetricCipher
    {
        public int BlockSize => 8;

        public Action? OnBlock
        {
            get; init;
        }

        public void SetKey(byte[] key)
        {
        }

        public byte[] EncryptBlock(byte[] block)
        {
            OnBlock?.Invoke();

            return (byte[])block.Clone();
        }

        public byte[] DecryptBlock(byte[] block) => (byte[])block.Clone();
    }

    [Test]
    public async Task CancellationDuringEncryptionPreservesExistingOutput()
    {
        using var cts = new CancellationTokenSource();
        var cipher = new IdentityCipher { OnBlock = () => cts.Cancel() };
        var context = new CipherContext(cipher, [0], EncryptionMode.ECB, PaddingMode.PKCS7, null,
            new CipherOptions { Parallelize = false, BufferSize = 32 });

        await File.WriteAllBytesAsync(PathFor("source"), new byte[100]);
        await File.WriteAllBytesAsync(PathFor("destination"), [42]);
        Assert.CatchAsync<OperationCanceledException>(async () => await context.EncryptAsync(PathFor("source"), PathFor("destination"), cts.Token));
        Assert.That(await File.ReadAllBytesAsync(PathFor("destination")), Is.EqualTo(new byte[] { 42 }));
        Assert.That(Directory.GetFiles(_directory, "*.tmp"), Is.Empty);
    }

    public static IEnumerable<TestCaseData> SmallFileCases()
    {
        string[] names = ["empty", "ascii-zero", "null-byte", "ends-in-null", "zero-block", "multiple-blocks-and-tail"];

        foreach (bool deal in new[] { false, true })
        {
            foreach (EncryptionMode mode in Enum.GetValues<EncryptionMode>())
            {
                foreach (PaddingMode padding in Enum.GetValues<PaddingMode>())
                {
                    for (int kind = 0; kind < names.Length; kind++)
                    {
                        yield return new TestCaseData(deal, mode, padding, kind)
                                                .SetName($"FileEdge_{(deal ? "DEAL" : "DES")}_{mode}_{padding}_{names[kind]}");
                    }
                }
            }
        }
    }

    [TestCaseSource(nameof(SmallFileCases))]
    public async Task SmallFilesWithOneBlockBuffer(bool deal, EncryptionMode mode, PaddingMode padding, int kind)
    {
        int blockSize = deal ? 16 : 8;
        byte[] source = kind switch
        {
            0 => [],
            1 => [(byte)'0'],
            2 => [0x00],
            3 => [0x41, 0x42, 0x00],
            4 => new byte[blockSize],
            _ => [.. Enumerable.Range(1, 2 * blockSize).Select(i => (byte)i), (byte)0]
        };

        var encryptor = ContextTests.Context(deal, mode, padding, bufferSize: blockSize);

        await File.WriteAllBytesAsync(PathFor("source.bin"), source);
        await encryptor.EncryptAsync(PathFor("source.bin"), PathFor("encrypted.bin"));

        long expectedLength = padding == PaddingMode.Zeros
            ? (source.Length + blockSize - 1) / blockSize * blockSize
            : (source.Length / blockSize + 1) * blockSize;

        Assert.That(new FileInfo(PathFor("encrypted.bin")).Length, Is.EqualTo(expectedLength));

        File.Delete(PathFor("source.bin"));

        var decryptor = ContextTests.Context(deal, mode, padding, bufferSize: blockSize);

        if (padding == PaddingMode.Zeros)
        {
            await decryptor.DecryptAsync(PathFor("encrypted.bin"), PathFor("recovered.bin"), source.LongLength);
        }
        else
        {
            await decryptor.DecryptAsync(PathFor("encrypted.bin"), PathFor("recovered.bin"));
        }

        Assert.That(new FileInfo(PathFor("recovered.bin")).Length, Is.EqualTo(source.LongLength));
        Assert.That(await File.ReadAllBytesAsync(PathFor("recovered.bin")), Is.EqualTo(source));
    }

    [TestCase(false)]
    [TestCase(true)]
    public async Task ZerosCannotInferOriginalLengthFromAllZeroBlock(bool deal)
    {
        int blockSize = deal ? 16 : 8;
        var context = ContextTests.Context(deal, EncryptionMode.ECB, PaddingMode.Zeros, bufferSize: blockSize);

        await File.WriteAllBytesAsync(PathFor("null.bin"), [0x00]);
        await File.WriteAllBytesAsync(PathFor("zero-block.bin"), new byte[blockSize]);
        await File.WriteAllBytesAsync(PathFor("ascii-zero.txt"), [(byte)'0']);
        await context.EncryptAsync(PathFor("null.bin"), PathFor("null.enc"));
        await context.EncryptAsync(PathFor("zero-block.bin"), PathFor("zero-block.enc"));
        await context.EncryptAsync(PathFor("ascii-zero.txt"), PathFor("ascii-zero.enc"));

        byte[] ciphertext = await File.ReadAllBytesAsync(PathFor("null.enc"));

        Assert.That(await File.ReadAllBytesAsync(PathFor("zero-block.enc")), Is.EqualTo(ciphertext));
        Assert.That(await File.ReadAllBytesAsync(PathFor("ascii-zero.enc")), Is.Not.EqualTo(ciphertext));
        Assert.ThrowsAsync<ArgumentException>(async () =>
            await context.DecryptAsync(PathFor("null.enc"), PathFor("without-length.bin")));
        Assert.That(File.Exists(PathFor("without-length.bin")), Is.False);

        await context.DecryptAsync(PathFor("null.enc"), PathFor("one-byte.bin"), 1);
        await context.DecryptAsync(PathFor("zero-block.enc"), PathFor("full-block.bin"), blockSize);
        Assert.That(await File.ReadAllBytesAsync(PathFor("one-byte.bin")), Is.EqualTo(new byte[] { 0x00 }));
        Assert.That(await File.ReadAllBytesAsync(PathFor("full-block.bin")), Is.EqualTo(new byte[blockSize]));
    }
}
