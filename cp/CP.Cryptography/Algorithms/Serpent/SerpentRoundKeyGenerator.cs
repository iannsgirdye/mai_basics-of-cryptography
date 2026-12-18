using System.Buffers.Binary;
using System.Numerics;
using Lab1.Cryptography.Interfaces;

namespace CP.Cryptography.Algorithms.Serpent;

public sealed class SerpentRoundKeyGenerator : IRoundKeyGenerator
{
    private const uint Phi = 0x9E3779B9;

    public byte[][] GenerateRoundKeys(byte[] key)
    {
        var words = Expand(key);
        var keys = new byte[33][];

        for (int i = 0; i < keys.Length; i++)
        {
            keys[i] = new byte[16];

            for (int j = 0; j < 4; j++)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(keys[i].AsSpan(j * 4), words[i * 4 + j]);
            }
        }

        return keys;
    }

    internal static uint[] Expand(byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);

        if (key.Length is not (16 or 24 or 32))
        {
            throw new ArgumentException("Ключ Serpent должен содержать 16, 24 или 32 байта", nameof(key));
        }

        // Первые восемь слов соответствуют индексам -8…-1 в спецификации.
        Span<uint> w = stackalloc uint[8 + 132];
        w.Clear();

        for (int i = 0; i < key.Length / 4; i++)
        {
            w[i] = BinaryPrimitives.ReadUInt32LittleEndian(key.AsSpan(i * 4));
        }

        if (key.Length < 32)
        {
            w[key.Length / 4] = 1;
        }

        for (int i = 0; i < 132; i++)
        {
            uint value = w[i] ^ w[i + 3] ^ w[i + 5] ^ w[i + 7] ^ Phi ^ (uint)i;
            w[i + 8] = BitOperations.RotateLeft(value, 11);
        }

        var keys = w[8..].ToArray();
        w.Clear();

        for (int i = 0; i < 33; i++)
        {
            SerpentTransform.Substitute(keys.AsSpan(i * 4, 4), (3 - i) & 7);
        }

        return keys;
    }
}
