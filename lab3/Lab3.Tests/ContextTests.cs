using Lab1.Cryptography.Core;
using Lab1.Cryptography.Enums;
using Lab3.Cryptography.Algorithms.Rijndael;
using NUnit.Framework;

namespace Lab3.Tests;

public class ContextTests
{
    // Первые два блока примеров AES-128 из NIST SP 800-38A, приложение F.
    [TestCase(EncryptionMode.ECB, "3ad77bb40d7a3660a89ecaf32466ef97f5d3d58503b9699de785895a96fdbaaf")]
    [TestCase(EncryptionMode.CBC, "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2")]
    [TestCase(EncryptionMode.CFB, "3b3fd92eb72dad20333449f8e83cfb4ac8a64537a0b3a93fcde3cdad9f1ce58b")]
    [TestCase(EncryptionMode.OFB, "3b3fd92eb72dad20333449f8e83cfb4a7789508d16918f03f53c52dac54ed825")]
    [TestCase(EncryptionMode.CTR, "874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff")]
    public async Task AesModeVectors(EncryptionMode mode, string ciphertext)
    {
        byte[] key = Convert.FromHexString("2b7e151628aed2a6abf7158809cf4f3c");
        byte[]? iv = mode switch
        {
            EncryptionMode.ECB => null,
            EncryptionMode.CTR => Convert.FromHexString("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"),
            _ => Convert.FromHexString("000102030405060708090a0b0c0d0e0f")
        };
        byte[] data = Convert.FromHexString("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51");
        byte[] expected = Convert.FromHexString(ciphertext);
        var context = new CipherContext(new RijndaelCipher(), key, mode, PaddingMode.Zeros, iv);

        Assert.That(await context.EncryptAsync(data), Is.EqualTo(expected));
        Assert.That(await context.DecryptAsync(expected, data.Length), Is.EqualTo(data));
    }

    [Test]
    public async Task EveryModeAndPaddingRestoresTrailingZeros(
        [Values] EncryptionMode mode, [Values] PaddingMode padding)
    {
        var context = CreateContext(mode, padding);
        var data = new byte[257];
        new Random(2026).NextBytes(data);
        data[^2] = data[^1] = 0;

        var encrypted = await context.EncryptAsync(data);
        var recovered = padding == PaddingMode.Zeros
            ? await context.DecryptAsync(encrypted, data.Length)
            : await context.DecryptAsync(encrypted);

        Assert.That(recovered, Is.EqualTo(data));
    }

    [Test]
    public async Task FileAndArrayAgreeAcrossBufferBoundaries([Values] EncryptionMode mode)
    {
        var directory = Directory.CreateTempSubdirectory("lab3-test-");
        string input = Path.Combine(directory.FullName, "input");
        string encrypted = Path.Combine(directory.FullName, "encrypted");
        string restored = Path.Combine(directory.FullName, "restored");

        try
        {
            var context = CreateContext(mode, PaddingMode.Zeros);
            foreach (int length in new[] { 0, 1, 24, 48, 49, 255 })
            {
                var data = new byte[length];
                new Random(2026).NextBytes(data.AsSpan(0, Math.Max(0, length - 1)));
                await File.WriteAllBytesAsync(input, data);
                await context.EncryptAsync(input, encrypted);
                Assert.That(await File.ReadAllBytesAsync(encrypted), Is.EqualTo(await context.EncryptAsync(data)));
                await context.DecryptAsync(encrypted, restored, length);
                Assert.That(await File.ReadAllBytesAsync(restored), Is.EqualTo(data));
            }
        }
        finally
        {
            File.Delete(input);
            File.Delete(encrypted);
            File.Delete(restored);
            directory.Delete();
        }
    }

    private static CipherContext CreateContext(EncryptionMode mode, PaddingMode padding)
    {
        byte[] iv = Enumerable.Range(0, 24).Select(i => (byte)i).ToArray();
        return new CipherContext(new RijndaelCipher(24, 0x1D), new byte[32], mode, padding,
            mode == EncryptionMode.ECB ? null : iv, new CipherOptions { BufferSize = 50 });
    }
}
