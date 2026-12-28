using System.Buffers.Binary;
using System.Numerics;
using Lab1.Cryptography.Interfaces;

namespace CP.Cryptography.Algorithms.RC5;

public sealed class Rc5Cipher : ISymmetricCipher
{
    private uint[]? _keys;

    public int BlockSize => 8;

    public void SetKey(byte[] key) => _keys = Rc5RoundKeyGenerator.Expand(key);

    public byte[] EncryptBlock(byte[] block) => Transform(block, false);

    public byte[] DecryptBlock(byte[] block) => Transform(block, true);

    private byte[] Transform(byte[] block, bool decrypt)
    {
        ArgumentNullException.ThrowIfNull(block);

        if (block.Length != BlockSize)
        {
            throw new ArgumentException("Размер блока RC5 — 8 байт", nameof(block));
        }

        var s = _keys ?? throw new InvalidOperationException("Ключ RC5 не установлен");
        uint a = BinaryPrimitives.ReadUInt32LittleEndian(block);
        uint b = BinaryPrimitives.ReadUInt32LittleEndian(block.AsSpan(4));

        unchecked
        {
            if (!decrypt)
            {
                a += s[0];
                b += s[1];

                for (int i = 1; i <= Rc5RoundKeyGenerator.Rounds; i++)
                {
                    a = BitOperations.RotateLeft(a ^ b, (int)b) + s[2 * i];
                    b = BitOperations.RotateLeft(b ^ a, (int)a) + s[2 * i + 1];
                }
            }
            else
            {
                for (int i = Rc5RoundKeyGenerator.Rounds; i > 0; i--)
                {
                    b = BitOperations.RotateRight(b - s[2 * i + 1], (int)a) ^ a;
                    a = BitOperations.RotateRight(a - s[2 * i], (int)b) ^ b;
                }

                b -= s[1];
                a -= s[0];
            }
        }

        var result = new byte[BlockSize];
        BinaryPrimitives.WriteUInt32LittleEndian(result, a);
        BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(4), b);

        return result;
    }
}
