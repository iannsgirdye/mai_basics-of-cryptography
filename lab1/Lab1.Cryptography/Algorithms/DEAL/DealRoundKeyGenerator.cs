using Lab1.Cryptography.Algorithms.DES;
using Lab1.Cryptography.Core;
using Lab1.Cryptography.Interfaces;

namespace Lab1.Cryptography.Algorithms.DEAL;

public sealed class DealRoundKeyGenerator : IRoundKeyGenerator
{
    public byte[][] GenerateRoundKeys(byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);

        if (key.Length is not (16 or 24 or 32))
        {
            throw new ArgumentException("Ключ DEAL должен занимать 16, 24 или 32 байта", nameof(key));
        }

        int parts = key.Length / 8;
        int rounds = parts == 4 ? 8 : 6;
        var h = new DesCipher();

        h.SetKey(Convert.FromHexString("0123456789ABCDEF"));

        var keys = new byte[rounds][];
        byte[] previous = new byte[8];

        for (int i = 0; i < rounds; i++)
        {
            var input = BitOperations.Xor(key[((i % parts) * 8)..((i % parts + 1) * 8)], previous);

            if (i >= parts)
            {
                input[0] ^= (byte)(0x80 >> (i - parts));
            }

            previous = h.EncryptBlock(input);
            keys[i] = previous;
        }

        return keys;
    }
}
