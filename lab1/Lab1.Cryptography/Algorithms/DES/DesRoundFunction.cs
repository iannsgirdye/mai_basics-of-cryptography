using Lab1.Cryptography.Core;
using Lab1.Cryptography.Interfaces;

namespace Lab1.Cryptography.Algorithms.DES;

public sealed class DesRoundFunction : IRoundFunction
{
    public byte[] Transform(byte[] block, byte[] roundKey)
    {
        ArgumentNullException.ThrowIfNull(block);
        ArgumentNullException.ThrowIfNull(roundKey);

        if (block.Length != 4 || roundKey.Length != 6)
        {
            throw new ArgumentException("F DES принимает половину 4 байта и ключ 6 байт");
        }

        var expanded = BitOperations.Xor(BitOperations.Permute(block, DesTables.E), roundKey);
        ulong value = 0;

        foreach (byte b in expanded)
        {
            value = (value << 8) | b;
        }

        var substituted = new byte[4];

        for (int i = 0; i < 8; i++)
        {
            int six = (int)(value >> (42 - 6 * i)) & 63;
            int row = ((six & 32) >> 4) | (six & 1);
            int column = (six >> 1) & 15;

            substituted[i / 2] |= (byte)(DesTables.S[i][row * 16 + column] << (i % 2 == 0 ? 4 : 0));
        }

        return BitOperations.Permute(substituted, DesTables.P);
    }
}
