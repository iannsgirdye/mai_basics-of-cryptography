using CP.Cryptography.Algorithms.RC5;
using CP.Cryptography.Algorithms.Serpent;
using Lab1.Cryptography.Interfaces;
using NUnit.Framework;

namespace CP.Tests;

public class CipherTests
{
    // Rivest, The RC5 Encryption Algorithm, p. 12.
    [TestCase("00000000000000000000000000000000", "0000000000000000", "21A5DBEE154B8F6D")]
    [TestCase("915F4619BE41B2516355A50110A9CE91", "21A5DBEE154B8F6D", "F7C013AC5B2B8952")]
    [TestCase("783348E75AEB0F2FD7B169BB8DC16787", "F7C013AC5B2B8952", "2F42B3B70369FC92")]
    [TestCase("DC49DB1375A5584F6485B413B5F12BAF", "2F42B3B70369FC92", "65C178B284D197CC")]
    [TestCase("5269F149D41BA0152497574D7F153125", "65C178B284D197CC", "EB44E415DA319824")]
    public void Rc5KnownAnswer(string key, string plain, string cipher)
        => Verify(new Rc5Cipher(), Convert.FromHexString(key), plain, cipher);

    // NESSIE, Set 4, vector 0 for each key size.
    [TestCase(16, "563E2CF8740A27C164804560391E9B27")]
    [TestCase(24, "6AB816C82DE53B93005008AFA2246A02")]
    [TestCase(32, "2868B7A2D28ECD5E4FDEFAC3C4330074")]
    public void SerpentKnownAnswer(int size, string cipher)
        => Verify(new SerpentCipher(), Enumerable.Range(0, size).Select(i => (byte)i).ToArray(),
            "00112233445566778899AABBCCDDEEFF", cipher);

    private static void Verify(ISymmetricCipher algorithm, byte[] key, string plain, string cipher)
    {
        algorithm.SetKey(key);
        var input = Convert.FromHexString(plain);
        var encrypted = Convert.FromHexString(cipher);

        Assert.That(algorithm.EncryptBlock(input), Is.EqualTo(encrypted));
        Assert.That(algorithm.DecryptBlock(encrypted), Is.EqualTo(input));
        Assert.That(Convert.ToHexString(input), Is.EqualTo(plain));
        Assert.That(Convert.ToHexString(encrypted), Is.EqualTo(cipher));
    }

    [TestCase(true)]
    [TestCase(false)]
    public void ValidateInputs(bool rc5)
    {
        ISymmetricCipher cipher = rc5 ? new Rc5Cipher() : new SerpentCipher();

        Assert.Throws<InvalidOperationException>(() => cipher.EncryptBlock(new byte[cipher.BlockSize]));
        Assert.Throws<ArgumentException>(() => cipher.SetKey(new byte[15]));
        Assert.Throws<ArgumentException>(() => cipher.SetKey(new byte[rc5 ? 24 : 33]));
        cipher.SetKey(new byte[16]);
        Assert.Throws<ArgumentException>(() => cipher.EncryptBlock(new byte[cipher.BlockSize + 1]));
        Assert.Throws<ArgumentException>(() => cipher.DecryptBlock([]));
    }

    [Test]
    public void SerpentLayersAreInvertible()
    {
        uint[] original = [0xAAAAAAAA, 0xCCCCCCCC, 0xF0F0F0F0, 0xFF00FF00];
        var words = original.ToArray();

        for (int i = 0; i < 8; i++)
        {
            SerpentTransform.Substitute(words, i);
            SerpentTransform.Substitute(words, i, inverse: true);
            Assert.That(words, Is.EqualTo(original));
        }

        SerpentTransform.Linear(words);
        SerpentTransform.InverseLinear(words);
        Assert.That(words, Is.EqualTo(original));
    }

    [Test]
    public void KeySchedules()
    {
        var rc5 = new Rc5RoundKeyGenerator().GenerateRoundKeys(new byte[16]);
        var serpent = new SerpentRoundKeyGenerator().GenerateRoundKeys(new byte[16]);

        Assert.That(rc5, Has.Length.EqualTo(13));
        Assert.That(rc5.All(pair => pair.Length == 8));
        Assert.That(serpent, Has.Length.EqualTo(33));
        Assert.That(serpent.All(round => round.Length == 16));
    }
}
