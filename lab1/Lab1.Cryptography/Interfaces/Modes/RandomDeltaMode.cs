using System.Numerics;
using Lab1.Cryptography.Core;
using Lab1.Cryptography.Interfaces;

namespace Lab1.Cryptography.Modes;

public sealed class RandomDeltaMode(ISymmetricCipher cipher, bool decrypt, byte[] iv, CipherOptions options)
    : CounterModeBase(cipher, decrypt, options,
        new BigInteger(iv.AsSpan(0, iv.Length / 2), isUnsigned: true, isBigEndian: true),
        ReadDelta(iv), cipher.BlockSize / 2, true)
{
    private static BigInteger ReadDelta(byte[] iv)
    {
        var delta = new BigInteger(iv.AsSpan(iv.Length / 2), isUnsigned: true, isBigEndian: true);

        if (delta.IsEven)
        {
            throw new ArgumentException("Приращение Random Delta должно быть нечётным", nameof(iv));
        }

        return delta;
    }
}
