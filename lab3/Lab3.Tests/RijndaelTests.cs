using Lab1.Cryptography.Interfaces;
using Lab3.Cryptography.Algorithms.Rijndael;
using Lab3.Cryptography.Fields;
using NUnit.Framework;

namespace Lab3.Tests;

public class RijndaelTests
{
    // FIPS 197, приложение C (редакция 2001 года).
    [TestCase(16, "69C4E0D86A7B0430D8CDB78070B4C55A")]
    [TestCase(24, "DDA97CA4864CDFE06EAF70A0EC0D7191")]
    [TestCase(32, "8EA2B7CA516745BFEAFC49904B496089")]
    public void AesVectors(int keySize, string ciphertext)
    {
        var key = Enumerable.Range(0, keySize).Select(i => (byte)i).ToArray();
        CheckVector(key, Convert.FromHexString("00112233445566778899AABBCCDDEEFF"), ciphertext);
    }

    // Векторы Брайана Гладмана для блоков 192 и 256 бит. Источник указан в README.
    [TestCase(16, "b24d275489e82bb8f7375e0d5fcdb1f481757c538b65148a")]
    [TestCase(24, "725ae43b5f3161de806a7c93e0bca93c967ec1ae1b71e1cf")]
    [TestCase(32, "0ebacf199e3315c2e34b24fcc7c46ef4388aa475d66c194c")]
    [TestCase(16, "7d15479076b69a46ffb3b3beae97ad8313f622f67fedb487de9f06b9ed9c8f19")]
    [TestCase(24, "5d7101727bb25781bf6715b0e6955282b9610e23a43c2eb062699f0ebf5887b2")]
    [TestCase(32, "a49406115dfb30a40418aafa4869b7c6a886ff31602a7dd19c889dc64f7e4e7a")]
    public void WideBlockVectors(int keySize, string ciphertext)
    {
        const string key = "2b7e151628aed2a6abf7158809cf4f3c762e7160f38b4da56a784d9045190cfe";
        const string block = "3243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c8";
        CheckVector(Convert.FromHexString(key[..(keySize * 2)]),
            Convert.FromHexString(block[..ciphertext.Length]), ciphertext);
    }

    private static void CheckVector(byte[] key, byte[] block, string ciphertext)
    {
        ISymmetricCipher cipher = new RijndaelCipher(block.Length);
        cipher.SetKey(key);
        byte[] expected = Convert.FromHexString(ciphertext);

        Assert.That(cipher.DecryptBlock(expected), Is.EqualTo(block));
        Assert.That(cipher.EncryptBlock(block), Is.EqualTo(expected));
    }

    [Test]
    public void FirstRoundMatchesLectureAndFips197()
    {
        IRoundKeyGenerator generator = new RijndaelRoundKeyGenerator();
        IRoundFunction round = new RijndaelRoundFunction();
        var keys = generator.GenerateRoundKeys(Convert.FromHexString("000102030405060708090A0B0C0D0E0F"));
        var state = Convert.FromHexString("00102030405060708090A0B0C0D0E0F0");
        Assert.That(keys, Has.Length.EqualTo(11));
        Assert.That(Convert.ToHexString(keys[1]), Is.EqualTo("D6AA74FDD2AF72FADAA678F1D6AB76FE"));
        Assert.That(Convert.ToHexString(round.Transform(state, keys[1])),
            Is.EqualTo("89D810E8855ACE682D1843D8CB128FE4"));
    }

    [Test]
    public void AllModuliAndLengths()
    {
        int[] sizes = [16, 24, 32];
        var random = new Random(2026);
        foreach (int blockSize in sizes)
        foreach (int keySize in sizes)
        {
            var block = new byte[blockSize];
            var key = new byte[keySize];
            random.NextBytes(block);
            random.NextBytes(key);
            var results = new HashSet<string>();
            foreach (byte modulus in new GaloisFieldService().GetIrreduciblePolynomials())
            {
                var cipher = new RijndaelCipher(blockSize, modulus);
                cipher.SetKey(key);
                var encrypted = cipher.EncryptBlock(block);
                results.Add(Convert.ToHexString(encrypted));
                Assert.That(cipher.DecryptBlock(encrypted), Is.EqualTo(block));
            }

            Assert.That(results, Has.Count.EqualTo(30));
        }
    }

    [Test]
    public void ExpandedKeysAreIndependentOfCallerAndCanBeReplaced()
    {
        var cipher = new RijndaelCipher();
        var key = new byte[16];
        var data = new byte[16];
        cipher.SetKey(key);
        byte[] first = cipher.EncryptBlock(data);
        key[0] = 1;
        cipher.EncryptBlock(key);
        Assert.That(cipher.EncryptBlock(data), Is.EqualTo(first));
        Assert.That(data, Is.All.Zero);
        cipher.SetKey(key);
        Assert.That(cipher.EncryptBlock(data), Is.Not.EqualTo(first));
    }

    [Test]
    public void RejectsInvalidParameters()
    {
        Assert.Throws<ArgumentException>(() => new RijndaelCipher(modulus: 1));
        Assert.Throws<ArgumentOutOfRangeException>(() => new RijndaelCipher(20));
        var cipher = new RijndaelCipher();
        Assert.Throws<InvalidOperationException>(() => cipher.EncryptBlock(new byte[16]));
        Assert.Throws<ArgumentException>(() => cipher.SetKey(new byte[12]));
        cipher.SetKey(new byte[32]);
        Assert.Throws<ArgumentException>(() => cipher.DecryptBlock(new byte[32]));
    }
}
