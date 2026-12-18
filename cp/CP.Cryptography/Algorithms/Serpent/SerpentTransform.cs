using System.Numerics;

namespace CP.Cryptography.Algorithms.Serpent;

internal static class SerpentTransform
{
    // Serpent-1, приложение A.5. Строка задаёт выходы для входов от 0 до 15.
    private static readonly byte[][] Boxes =
    [
        [3, 8, 15, 1, 10, 6, 5, 11, 14, 13, 4, 2, 7, 0, 9, 12],
        [15, 12, 2, 7, 9, 0, 5, 10, 1, 11, 14, 8, 6, 13, 3, 4],
        [8, 6, 7, 9, 3, 12, 10, 15, 13, 1, 14, 4, 0, 11, 5, 2],
        [0, 15, 11, 8, 12, 9, 6, 3, 13, 1, 2, 4, 10, 7, 5, 14],
        [1, 15, 8, 3, 12, 0, 11, 6, 2, 5, 4, 10, 9, 14, 7, 13],
        [15, 5, 2, 11, 4, 10, 9, 12, 0, 3, 14, 8, 13, 6, 7, 1],
        [7, 2, 12, 5, 8, 4, 6, 11, 14, 9, 1, 15, 13, 3, 10, 0],
        [1, 13, 15, 0, 14, 8, 2, 11, 7, 4, 12, 10, 9, 3, 5, 6]
    ];

    private static readonly byte[][] InverseBoxes = Boxes.Select(Invert).ToArray();

    private static byte[] Invert(byte[] box)
    {
        var inverse = new byte[16];

        for (byte i = 0; i < box.Length; i++)
        {
            inverse[box[i]] = i;
        }

        return inverse;
    }

    internal static void Substitute(Span<uint> x, int index, bool inverse = false)
    {
        var box = (inverse ? InverseBoxes : Boxes)[index];
        uint a = 0, b = 0, c = 0, d = 0;

        // В маске отмечены все позиции, где четыре входных бита образуют число i.
        for (int i = 0; i < 16; i++)
        {
            uint mask = ((i & 1) == 0 ? ~x[0] : x[0]) & ((i & 2) == 0 ? ~x[1] : x[1])
                      & ((i & 4) == 0 ? ~x[2] : x[2]) & ((i & 8) == 0 ? ~x[3] : x[3]);
            byte value = box[i];

            if ((value & 1) != 0) a |= mask;
            if ((value & 2) != 0) b |= mask;
            if ((value & 4) != 0) c |= mask;
            if ((value & 8) != 0) d |= mask;
        }

        (x[0], x[1], x[2], x[3]) = (a, b, c, d);
    }

    internal static void Linear(Span<uint> x)
    {
        x[0] = BitOperations.RotateLeft(x[0], 13);
        x[2] = BitOperations.RotateLeft(x[2], 3);
        x[1] ^= x[0] ^ x[2];
        x[3] ^= x[2] ^ (x[0] << 3);
        x[1] = BitOperations.RotateLeft(x[1], 1);
        x[3] = BitOperations.RotateLeft(x[3], 7);
        x[0] ^= x[1] ^ x[3];
        x[2] ^= x[3] ^ (x[1] << 7);
        x[0] = BitOperations.RotateLeft(x[0], 5);
        x[2] = BitOperations.RotateLeft(x[2], 22);
    }

    internal static void InverseLinear(Span<uint> x)
    {
        x[2] = BitOperations.RotateRight(x[2], 22);
        x[0] = BitOperations.RotateRight(x[0], 5);
        x[2] ^= x[3] ^ (x[1] << 7);
        x[0] ^= x[1] ^ x[3];
        x[3] = BitOperations.RotateRight(x[3], 7);
        x[1] = BitOperations.RotateRight(x[1], 1);
        x[3] ^= x[2] ^ (x[0] << 3);
        x[1] ^= x[0] ^ x[2];
        x[2] = BitOperations.RotateRight(x[2], 3);
        x[0] = BitOperations.RotateRight(x[0], 13);
    }
}
