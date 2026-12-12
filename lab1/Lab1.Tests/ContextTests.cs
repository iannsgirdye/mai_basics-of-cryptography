using Lab1.Cryptography.Algorithms.DES;
using Lab1.Cryptography.Algorithms.DEAL;
using Lab1.Cryptography.Core;
using Lab1.Cryptography.Enums;
using Lab1.Cryptography.Interfaces;
using NUnit.Framework;

namespace Lab1.Tests;

public class ContextTests
{
    public static IEnumerable<TestCaseData> Configurations()
    {
        foreach (bool deal in new[] { false, true })
        {
            foreach (EncryptionMode mode in Enum.GetValues<EncryptionMode>())
            {
                foreach (PaddingMode padding in Enum.GetValues<PaddingMode>())
                {
                    yield return new TestCaseData(deal, mode, padding);
                }
            }
        }
    }

    internal static CipherContext Context(bool deal, EncryptionMode mode, PaddingMode padding,
        bool parallel = true, bool usePadding = true, int bufferSize = 33)
    {
        ISymmetricCipher cipher = deal ? new DealCipher() : new DesCipher();
        byte[] key = deal ? Enumerable.Range(0, 32).Select(i => (byte)i).ToArray() : Convert.FromHexString("133457799BBCDFF1");
        var iv = Enumerable.Range(0, cipher.BlockSize).Select(i => (byte)(i + 1)).ToArray();

        iv[^1] |= 1;

        return new CipherContext(cipher, key, mode, padding, mode == EncryptionMode.ECB ? null : iv,
            new CipherOptions { Parallelize = parallel, UsePadding = usePadding, BufferSize = bufferSize });
    }

    [TestCaseSource(nameof(Configurations))]
    public async Task ArraysRoundTripAndParallelMatchesSequential(bool deal, EncryptionMode mode, PaddingMode padding)
    {
        int size = deal ? 16 : 8;
        var sequential = Context(deal, mode, padding, false);
        var parallel = Context(deal, mode, padding);

        foreach (int length in new[] { 0, 1, size - 1, size, size + 1, 2 * size, 127 })
        {
            byte[] data = new byte[length];

            new Random(length).NextBytes(data);

            if (length > 0)
            {
                data[^1] = 0;
            }

            var ciphertext = await parallel.EncryptAsync(data);
            var recovered = padding == PaddingMode.Zeros ? await sequential.DecryptAsync(ciphertext, length)
                : await sequential.DecryptAsync(ciphertext);

            Assert.That(recovered, Is.EqualTo(data));

            if (padding != PaddingMode.ISO10126)
            {
                Assert.That(await sequential.EncryptAsync(data), Is.EqualTo(ciphertext));
            }

            Assert.That(padding == PaddingMode.Zeros ? await parallel.DecryptAsync(ciphertext, length)
                            : await parallel.DecryptAsync(ciphertext), Is.EqualTo(data));
        }
    }

    [TestCase(EncryptionMode.CFB)]
    [TestCase(EncryptionMode.OFB)]
    [TestCase(EncryptionMode.CTR)]
    [TestCase(EncryptionMode.RandomDelta)]
    public async Task GammaModesSupportPartialBlocksWithoutPadding(EncryptionMode mode)
    {
        foreach (bool deal in new[] { false, true })
        {
            foreach (int length in new[] { 0, 1, 7, 8, 15, 16, 17, 137 })
            {
                var context = Context(deal, mode, PaddingMode.PKCS7, usePadding: false);
                var data = Enumerable.Range(0, length).Select(i => (byte)i).ToArray();
                var encrypted = await context.EncryptAsync(data);

                Assert.That(encrypted.Length, Is.EqualTo(length));
                Assert.That(await context.DecryptAsync(encrypted), Is.EqualTo(data));
            }
        }
    }

    [TestCase(EncryptionMode.CBC, "E5C7CDDE872BF27C43E934008C389C0F683788499A7C05F6")]
    [TestCase(EncryptionMode.CFB, "F3096249C7F46E51A69E839B1A92F78403467133898EA622")]
    public async Task Fips81ModeKnownAnswers(EncryptionMode mode, string expected)
    {
        byte[] plain = Convert.FromHexString("4E6F77206973207468652074696D6520666F7220616C6C20");
        var context = new CipherContext(new DesCipher(), Convert.FromHexString("0123456789ABCDEF"), mode,
            PaddingMode.Zeros, Convert.FromHexString("1234567890ABCDEF"));

        Assert.That(await context.EncryptAsync(plain), Is.EqualTo(Convert.FromHexString(expected)));
        Assert.That(await context.DecryptAsync(Convert.FromHexString(expected), plain.Length), Is.EqualTo(plain));
    }

    private sealed class IdentityCipher(int size = 8) : ISymmetricCipher
    {
        public int BlockSize => size;

        public void SetKey(byte[] key)
        {
        }

        public byte[] EncryptBlock(byte[] block) => (byte[])block.Clone();

        public byte[] DecryptBlock(byte[] block) => (byte[])block.Clone();
    }

    [Test]
    public async Task CounterEncodingCarryAndRandomDeltaWrap()
    {
        var ctr = new CipherContext(new IdentityCipher(), [0], EncryptionMode.CTR, PaddingMode.Zeros,
            Convert.FromHexString("00000000000000FF"), new CipherOptions { UsePadding = false });

        Assert.That(await ctr.EncryptAsync(new byte[16]), Is.EqualTo(Convert.FromHexString("00000000000000FF0000000000000100")));

        var rd = new CipherContext(new IdentityCipher(), [0], EncryptionMode.RandomDelta, PaddingMode.Zeros,
            Convert.FromHexString("FFFFFFFE00000003"), new CipherOptions { UsePadding = false });

        Assert.That(await rd.EncryptAsync(new byte[24]), Is.EqualTo(Convert.FromHexString("00000000FFFFFFFE00000000000000010000000000000004")));

        var exhausted = new CipherContext(new IdentityCipher(), [0], EncryptionMode.CTR, PaddingMode.Zeros,
            Convert.FromHexString("FFFFFFFFFFFFFFFF"), new CipherOptions { UsePadding = false });

        Assert.That(await exhausted.EncryptAsync(new byte[8]), Has.Length.EqualTo(8));
        Assert.ThrowsAsync<InvalidOperationException>(async () => await exhausted.EncryptAsync(new byte[9]));

        var smallRd = new CipherContext(new IdentityCipher(2), [0], EncryptionMode.RandomDelta, PaddingMode.Zeros,
            [0, 1], new CipherOptions { UsePadding = false });

        Assert.That(await smallRd.EncryptAsync(new byte[512]), Has.Length.EqualTo(512));
        Assert.ThrowsAsync<InvalidOperationException>(async () => await smallRd.EncryptAsync(new byte[513]));
    }

    [Test]
    public async Task PcbcUsesBothPreviousPlaintextAndCiphertext()
    {
        var context = new CipherContext(new IdentityCipher(), [0], EncryptionMode.PCBC, PaddingMode.Zeros,
            Convert.FromHexString("0102030405060708"));
        byte[] plain = Convert.FromHexString("101010101010101020202020202020203030303030303030");
        byte[] expected = Convert.FromHexString("111213141516171821222324252627283132333435363738");

        Assert.That(await context.EncryptAsync(plain), Is.EqualTo(expected));
        Assert.That(await context.DecryptAsync(expected, plain.Length), Is.EqualTo(plain));
    }

    private sealed class IncrementCipher : ISymmetricCipher
    {
        public int BlockSize => 8;

        public void SetKey(byte[] key)
        {
        }

        public byte[] EncryptBlock(byte[] block) => block.Select(b => unchecked((byte)(b + 1))).ToArray();

        public byte[] DecryptBlock(byte[] block) => block.Select(b => unchecked((byte)(b - 1))).ToArray();
    }

    [Test]
    public async Task OfbFeedsPreviousGammaIntoEncryption()
    {
        var context = new CipherContext(new IncrementCipher(), [0], EncryptionMode.OFB, PaddingMode.Zeros,
            new byte[8], new CipherOptions { UsePadding = false });
        byte[] expected = [.. Enumerable.Repeat((byte)1, 8), .. Enumerable.Repeat((byte)2, 8), (byte)3];

        Assert.That(await context.EncryptAsync(new byte[17]), Is.EqualTo(expected));
        Assert.That(await context.DecryptAsync(expected), Is.EqualTo(new byte[17]));
    }

    [Test]
    public void InvalidContextAndCiphertextAreRejected()
    {
        Assert.Throws<ArgumentException>(() => new CipherContext(new DesCipher(), new byte[8], EncryptionMode.CBC, PaddingMode.PKCS7));
        Assert.Throws<ArgumentException>(() => new CipherContext(new DesCipher(), new byte[8], EncryptionMode.RandomDelta, PaddingMode.PKCS7, new byte[8]));
        Assert.Throws<ArgumentOutOfRangeException>(() => new CipherContext(new DesCipher(), new byte[8], (EncryptionMode)99, PaddingMode.PKCS7));
        Assert.Throws<ArgumentException>(() => Context(false, EncryptionMode.CBC, PaddingMode.PKCS7, usePadding: false));
        Assert.Throws<ArgumentException>(() => new CipherContext(new DesCipher(), new byte[8], EncryptionMode.ECB, PaddingMode.PKCS7, null, "invalid"));
        Assert.ThrowsAsync<InvalidDataException>(async () => await Context(false, EncryptionMode.ECB, PaddingMode.PKCS7).DecryptAsync(new byte[7]));
        Assert.ThrowsAsync<InvalidDataException>(async () => await Context(false, EncryptionMode.ECB, PaddingMode.PKCS7).DecryptAsync([]));
        Assert.ThrowsAsync<ArgumentException>(async () => await Context(false, EncryptionMode.ECB, PaddingMode.Zeros).DecryptAsync(new byte[8]));
        Assert.ThrowsAsync<InvalidDataException>(async () => await Context(false, EncryptionMode.ECB, PaddingMode.Zeros).DecryptAsync(new byte[8], 0));
    }

    [Test]
    public async Task ReusedContextResetsStateAndHandlesConcurrentCalls()
    {
        var context = Context(true, EncryptionMode.CBC, PaddingMode.PKCS7);
        var data = Enumerable.Range(0, 157).Select(i => (byte)i).ToArray();
        var results = await Task.WhenAll(Enumerable.Range(0, 4).Select(_ => context.EncryptAsync(data)));

        foreach (var result in results)
        {
            Assert.That(result, Is.EqualTo(results[0]));
        }

        Assert.That(await context.DecryptAsync(results[0]), Is.EqualTo(data));

        using var cts = new CancellationTokenSource();

        cts.Cancel();
        Assert.ThrowsAsync<TaskCanceledException>(async () => await context.EncryptAsync(data, cts.Token));
        Assert.That(await context.EncryptAsync(data), Is.EqualTo(results[0]));
    }
}
