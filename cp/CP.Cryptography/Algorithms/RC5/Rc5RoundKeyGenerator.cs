using System.Buffers.Binary;
using System.Numerics;
using Lab1.Cryptography.Interfaces;

namespace CP.Cryptography.Algorithms.RC5;

public sealed class Rc5RoundKeyGenerator : IRoundKeyGenerator
{
    private const uint P = 0xB7E15163;
    private const uint Q = 0x9E3779B9;
    internal const int Rounds = 12;

    public byte[][] GenerateRoundKeys(byte[] key)
    {
        var words = Expand(key);
        var result = new byte[Rounds + 1][];

        for (int i = 0; i < result.Length; i++)
        {
            result[i] = new byte[8];
            BinaryPrimitives.WriteUInt32LittleEndian(result[i], words[2 * i]);
            BinaryPrimitives.WriteUInt32LittleEndian(result[i].AsSpan(4), words[2 * i + 1]);
        }

        return result;
    }

    internal static uint[] Expand(byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);

        if (key.Length != 16)
        {
            throw new ArgumentException("RC5-32/12/16 требует ключ длиной 16 байт", nameof(key));
        }

        Span<uint> l = stackalloc uint[4];

        for (int k = 0; k < l.Length; k++)
        {
            l[k] = BinaryPrimitives.ReadUInt32LittleEndian(key.AsSpan(k * 4));
        }

        var s = new uint[2 * (Rounds + 1)];
        s[0] = P;

        unchecked
        {
            for (int k = 1; k < s.Length; k++)
            {
                s[k] = s[k - 1] + Q;
            }

            uint a = 0, b = 0;

            for (int k = 0; k < 3 * Math.Max(s.Length, l.Length); k++)
            {
                int i = k % s.Length;
                int j = k % l.Length;
                a = s[i] = BitOperations.RotateLeft(s[i] + a + b, 3);
                b = l[j] = BitOperations.RotateLeft(l[j] + a + b, (int)(a + b));
            }
        }

        l.Clear();

        return s;
    }
}
