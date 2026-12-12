using Lab1.Cryptography.Enums;

namespace Lab1.Cryptography.Core;

public static class BitOperations
{
    public static byte[] Permute(byte[] data, int[] permutation,
    BitOrder bitOrder = BitOrder.MostSignificantFirst, IndexBase indexBase = IndexBase.One)
    {
        ArgumentNullException.ThrowIfNull(data);
        ArgumentNullException.ThrowIfNull(permutation);

        if (!Enum.IsDefined(bitOrder))
        {
            throw new ArgumentOutOfRangeException(nameof(bitOrder));
        }

        if (!Enum.IsDefined(indexBase))
        {
            throw new ArgumentOutOfRangeException(nameof(indexBase));
        }

        long bitCount = (long)data.Length * 8;
        var result = new byte[(permutation.Length + 7L) / 8];

        for (int i = 0; i < permutation.Length; i++)
        {
            long source = (long)permutation[i] - (int)indexBase;

            if (source < 0 || source >= bitCount)
            {
                throw new ArgumentOutOfRangeException(nameof(permutation), "Индекс бита вне входного значения");
            }

            if (bitOrder == BitOrder.LeastSignificantFirst)
            {
                source = bitCount - 1 - source;
            }

            int bit = (data[source / 8] >> (7 - (int)(source % 8))) & 1;

            result[i / 8] |= (byte)(bit << (7 - i % 8));
        }

        return result;
    }

    public static byte[] Xor(byte[] left, byte[] right)
    {
        ArgumentNullException.ThrowIfNull(left);
        ArgumentNullException.ThrowIfNull(right);

        if (left.Length != right.Length)
        {
            throw new ArgumentException("Размеры операндов XOR различаются");
        }

        var result = new byte[left.Length];

        for (int i = 0; i < result.Length; i++)
        {
            result[i] = (byte)(left[i] ^ right[i]);
        }

        return result;
    }

    public static uint RotateLeft28(uint value, int shift)
    {
        if (shift < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(shift));
        }

        shift %= 28;
        value &= 0x0FFFFFFF;

        return ((value << shift) | (value >> (28 - shift))) & 0x0FFFFFFF;
    }
}
