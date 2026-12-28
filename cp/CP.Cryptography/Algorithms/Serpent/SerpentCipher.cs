using System.Buffers.Binary;
using Lab1.Cryptography.Interfaces;

namespace CP.Cryptography.Algorithms.Serpent;

public sealed class SerpentCipher : ISymmetricCipher
{
    private uint[]? _keys;

    public int BlockSize => 16;

    public void SetKey(byte[] key) => _keys = SerpentRoundKeyGenerator.Expand(key);

    public byte[] EncryptBlock(byte[] block) => Transform(block, false);

    public byte[] DecryptBlock(byte[] block) => Transform(block, true);

    private static void Mix(Span<uint> x, uint[] keys, int round)
    {
        for (int j = 0; j < 4; j++)
        {
            x[j] ^= keys[4 * round + j];
        }
    }

    private byte[] Transform(byte[] block, bool decrypt)
    {
        ArgumentNullException.ThrowIfNull(block);

        if (block.Length != BlockSize)
        {
            throw new ArgumentException("Размер блока Serpent — 16 байт", nameof(block));
        }

        var keys = _keys ?? throw new InvalidOperationException("Ключ Serpent не установлен");
        Span<uint> x = stackalloc uint[4];

        for (int j = 0; j < 4; j++)
        {
            x[j] = BinaryPrimitives.ReadUInt32LittleEndian(block.AsSpan(4 * j));
        }

        if (!decrypt)
        {
            for (int i = 0; i < 32; i++)
            {
                Mix(x, keys, i);
                SerpentTransform.Substitute(x, i & 7);

                if (i < 31)
                {
                    SerpentTransform.Linear(x);
                }
            }

            Mix(x, keys, 32);
        }
        else
        {
            Mix(x, keys, 32);

            for (int i = 31; i >= 0; i--)
            {
                if (i < 31)
                {
                    SerpentTransform.InverseLinear(x);
                }

                SerpentTransform.Substitute(x, i & 7, inverse: true);
                Mix(x, keys, i);
            }
        }

        var result = new byte[BlockSize];

        for (int j = 0; j < 4; j++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(4 * j), x[j]);
        }

        return result;
    }
}
