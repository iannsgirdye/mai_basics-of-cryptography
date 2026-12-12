using Lab1.Cryptography.Algorithms.DES;
using Lab1.Cryptography.Algorithms.DEAL;
using Lab1.Cryptography.Core;
using Lab1.Cryptography.Enums;
using Lab1.Cryptography.Interfaces;
using NUnit.Framework;

namespace Lab1.Tests;

public class AlgorithmTests
{
    private static byte[] Hex(string text) => Convert.FromHexString(text);

    [TestCase("133457799BBCDFF1", "0123456789ABCDEF", "85E813540F0AB405")]
    [TestCase("0123456789ABCDEF", "4E6F772069732074", "3FA40E8A984D4815")]
    [TestCase("0123456789ABCDEF", "68652074696D6520", "6A271787AB8883F9")]
    [TestCase("0123456789ABCDEF", "666F7220616C6C20", "893D51EC4B563B53")]
    [TestCase("0000000000000000", "0000000000000000", "8CA64DE9C1B123A7")]
    public void DesKnownAnswer(string key, string plain, string encrypted)
    {
        var des = new DesCipher();

        des.SetKey(Hex(key));
        Assert.That(des.EncryptBlock(Hex(plain)), Is.EqualTo(Hex(encrypted)));
        Assert.That(des.DecryptBlock(Hex(encrypted)), Is.EqualTo(Hex(plain)));
    }

    [Test]
    public void DesKeyScheduleAndRoundFunction()
    {
        var keys = new DesRoundKeyGenerator().GenerateRoundKeys(Hex("133457799BBCDFF1"));

        Assert.That(keys, Has.Length.EqualTo(16));
        Assert.That(keys[0], Is.EqualTo(Hex("1B02EFFC7072")));
        Assert.That(keys[^1], Is.EqualTo(Hex("CB3D8B0E17F5")));
        Assert.That(new DesRoundFunction().Transform(Hex("F0AAF0AA"), keys[0]), Is.EqualTo(Hex("234AA9BB")));
    }

    [Test]
    public void DesParityBitsDoNotChangeEncryption()
    {
        var first = new DesCipher();
        var second = new DesCipher();
        byte[] key = Hex("133457799BBCDFF1");

        first.SetKey(key);
        second.SetKey(key.Select(b => (byte)(b ^ 1)).ToArray());
        Assert.That(second.EncryptBlock(new byte[8]), Is.EqualTo(first.EncryptBlock(new byte[8])));
    }

    public static IEnumerable<TestCaseData> DealVectors()
    {
        foreach (string file in new[] { "ecb_vk.txt", "ecb_vt.txt" })
        {
            string key = "", plain = "", index = "", keySize = "";

            foreach (string line in File.ReadLines(Path.Combine(TestContext.CurrentContext.TestDirectory, "TestData", file)))
            {
                string text = line.Trim();

                if (text.StartsWith("KEYSIZE="))
                {
                    keySize = text[8..];
                }
                else if (text.StartsWith("KEY="))
                {
                    key = text[4..];
                }
                else if (text.StartsWith("PT="))
                {
                    plain = text[3..];
                }
                else if (text.StartsWith("I="))
                {
                    index = text[2..];
                }
                else if (text.StartsWith("CT="))
                {
                    yield return new TestCaseData(key, plain, text[3..]).SetName($"DEAL_{file}_{keySize}_{index}");
                }
            }
        }
    }

    [TestCaseSource(nameof(DealVectors))]
    public void DealKnownAnswer(string key, string plain, string encrypted)
    {
        var cipher = new DealCipher();

        cipher.SetKey(Hex(key));
        Assert.That(cipher.EncryptBlock(Hex(plain)), Is.EqualTo(Hex(encrypted)));
        Assert.That(cipher.DecryptBlock(Hex(encrypted)), Is.EqualTo(Hex(plain)));
    }

    [TestCase(16, 6)]
    [TestCase(24, 6)]
    [TestCase(32, 8)]
    public void DealKeySizes(int length, int rounds)
    {
        Assert.That(new DealRoundKeyGenerator().GenerateRoundKeys(new byte[length]), Has.Length.EqualTo(rounds));
    }

    [Test]
    public void AdapterUsesFullDesEncryption()
    {
        Assert.That(new DesRoundFunctionAdapter().Transform(Hex("0123456789ABCDEF"), Hex("133457799BBCDFF1")),
            Is.EqualTo(Hex("85E813540F0AB405")));
    }

    [TestCase(BitOrder.MostSignificantFirst, IndexBase.Zero)]
    [TestCase(BitOrder.MostSignificantFirst, IndexBase.One)]
    [TestCase(BitOrder.LeastSignificantFirst, IndexBase.Zero)]
    [TestCase(BitOrder.LeastSignificantFirst, IndexBase.One)]
    public void BitIndexingConventions(BitOrder order, IndexBase start)
    {
        int[] positions = [0, 3, 8, 15, 15];
        int[] table = positions.Select(p => (order == BitOrder.MostSignificantFirst ? p : 15 - p) + (int)start).ToArray();

        Assert.That(BitOperations.Permute(Hex("9123"), table, order, start), Is.EqualTo(new byte[] { 0xD8 }));
    }

    [Test]
    public void PermutationRejectsInvalidIndicesAndSupportsExpansion()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => BitOperations.Permute([1], [0]));
        Assert.Throws<ArgumentOutOfRangeException>(() => BitOperations.Permute([1], [9]));
        Assert.That(BitOperations.Permute([0x80], Enumerable.Repeat(1, 16).ToArray()), Is.EqualTo(Hex("FFFF")));
        Assert.That(BitOperations.Permute([], []), Is.Empty);
    }

    private sealed class ToyKeys : IRoundKeyGenerator
    {
        public byte[][] GenerateRoundKeys(byte[] key) => [[1], [2], [3]];
    }

    private sealed class NonInvertibleRound : IRoundFunction
    {
        public byte[] Transform(byte[] block, byte[] roundKey) => block.Select(b => (byte)(b & roundKey[0])).ToArray();
    }

    [TestCase(true, false)]
    [TestCase(false, false)]
    [TestCase(false, true)]
    public void FeistelInvertsNonInvertibleRoundAndOddRoundCount(bool finalSwap, bool transformLeft)
    {
        var network = new FeistelNetwork(new ToyKeys(), new NonInvertibleRound(), 6, finalSwap, transformLeft);
        byte[] block = [1, 2, 3, 4, 5, 6];

        network.SetKey([0]);
        Assert.That(network.DecryptBlock(network.EncryptBlock(block)), Is.EqualTo(block));
    }

    [Test]
    public void KeyAndBlockValidation()
    {
        Assert.Throws<ArgumentException>(() => new DesCipher().SetKey(new byte[7]));
        Assert.Throws<ArgumentException>(() => new DealCipher().SetKey(new byte[17]));
        Assert.Throws<InvalidOperationException>(() => new DesCipher().EncryptBlock(new byte[8]));
        Assert.Throws<ArgumentException>(() => new DealCipher().EncryptBlock(new byte[8]));
    }
}
