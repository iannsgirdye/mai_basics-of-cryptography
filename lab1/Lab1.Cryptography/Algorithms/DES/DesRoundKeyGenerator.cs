using Lab1.Cryptography.Core;
using Lab1.Cryptography.Interfaces;

namespace Lab1.Cryptography.Algorithms.DES;

public sealed class DesRoundKeyGenerator : IRoundKeyGenerator
{
    public byte[][] GenerateRoundKeys(byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);

        if (key.Length != 8)
        {
            throw new ArgumentException("Ключ DES должен занимать 8 байт", nameof(key));
        }

        var pc1 = BitOperations.Permute(key, DesTables.PC1);
        ulong value = 0;

        foreach (byte b in pc1)
        {
            value = (value << 8) | b;
        }

        uint c = (uint)(value >> 28), d = (uint)(value & 0x0FFFFFFF);
        var keys = new byte[16][];

        for (int i = 0; i < keys.Length; i++)
        {
            c = BitOperations.RotateLeft28(c, DesTables.Shifts[i]);
            d = BitOperations.RotateLeft28(d, DesTables.Shifts[i]);

            ulong combined = ((ulong)c << 28) | d;
            var bytes = new byte[7];

            for (int j = 6; j >= 0; j--)
            {
                bytes[j] = (byte)combined;
                combined >>= 8;
            }

            keys[i] = BitOperations.Permute(bytes, DesTables.PC2);
        }

        return keys;
    }
}
