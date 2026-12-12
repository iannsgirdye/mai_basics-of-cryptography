using Lab1.Cryptography.Interfaces;
using Lab1.Cryptography.Paddings;
using NUnit.Framework;

namespace Lab1.Tests;

public class PaddingTests
{
    private static IPadding Create(int kind) => kind switch
    {
        0 => new ZerosPadding(),
        1 => new AnsiX923Padding(),
        2 => new Pkcs7Padding(),
        _ => new Iso10126Padding()
    };

    [Test]
    public void AllBoundaryLengthsAndTrailingZeroBytes()
    {
        foreach (int blockSize in new[] { 8, 16 })
        {
            foreach (int kind in Enumerable.Range(0, 4))
            {
                foreach (int length in Enumerable.Range(0, 2 * blockSize + 1))
                {
                    byte[] data = Enumerable.Range(0, length).Select(i => (byte)(i % 3 == 0 ? 0 : i)).ToArray();

                    if (length > 0)
                    {
                        data[^1] = 0;
                    }

                    var padding = Create(kind);
                    var padded = padding.Pad(data, blockSize);
                    int expected = kind == 0 ? (length + blockSize - 1) / blockSize * blockSize : (length / blockSize + 1) * blockSize;

                    Assert.That(padded.Length, Is.EqualTo(expected));
                    Assert.That(padding.Unpad(padded, blockSize, length), Is.EqualTo(data));
                }
            }
        }
    }

    [Test]
    public void ExactPaddingBytesAndMalformedTails()
    {
        Assert.That(new Pkcs7Padding().Pad([1, 2, 3, 4, 5], 8), Is.EqualTo(new byte[] { 1, 2, 3, 4, 5, 3, 3, 3 }));
        Assert.That(new AnsiX923Padding().Pad([1, 2, 3, 4, 5], 8), Is.EqualTo(new byte[] { 1, 2, 3, 4, 5, 0, 0, 3 }));
        Assert.Throws<InvalidDataException>(() => new Pkcs7Padding().Unpad([1, 2, 3, 4, 5, 2, 3, 3], 8));
        Assert.Throws<InvalidDataException>(() => new AnsiX923Padding().Unpad([1, 2, 3, 4, 5, 0, 1, 3], 8));

        foreach (int kind in new[] { 1, 2, 3 })
        {
            Assert.Throws<InvalidDataException>(() => Create(kind).Unpad(new byte[8], 8));
            Assert.Throws<InvalidDataException>(() => Create(kind).Unpad([], 8));
        }

        Assert.Throws<ArgumentException>(() => new ZerosPadding().Unpad(new byte[8], 8));
        Assert.Throws<InvalidDataException>(() => new ZerosPadding().Unpad(new byte[8], 8, 0));
        Assert.Throws<InvalidDataException>(() => new ZerosPadding().Unpad([1, 2, 3, 4, 5, 0, 1, 0], 8, 5));
    }
}
