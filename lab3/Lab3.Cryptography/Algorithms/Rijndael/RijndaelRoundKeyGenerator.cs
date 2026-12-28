using Lab1.Cryptography.Interfaces;
using Lab3.Cryptography.Fields;

namespace Lab3.Cryptography.Algorithms.Rijndael;

public sealed class RijndaelRoundKeyGenerator : IRoundKeyGenerator
{
    private readonly int _blockSize;
    private readonly RijndaelTables _tables;

    public RijndaelRoundKeyGenerator(int blockSize = 16, byte modulus = GaloisFieldService.AesModulus)
        : this(blockSize, new RijndaelTables(modulus)) { }

    internal RijndaelRoundKeyGenerator(int blockSize, RijndaelTables tables)
    {
        if (blockSize is not (16 or 24 or 32))
        {
            throw new ArgumentOutOfRangeException(nameof(blockSize), "Блок должен содержать 16, 24 или 32 байта");
        }

        _blockSize = blockSize;
        _tables = tables;
    }

    public byte[][] GenerateRoundKeys(byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.Length is not (16 or 24 or 32))
        {
            throw new ArgumentException("Ключ должен содержать 16, 24 или 32 байта", nameof(key));
        }

        int rounds = 6 + Math.Max(_blockSize, key.Length) / 4;
        var expanded = new byte[(rounds + 1) * _blockSize];
        key.CopyTo(expanded, 0);

        byte rcon = 1;
        ReadOnlySpan<byte> box = _tables.Forward;
        Span<byte> word = stackalloc byte[4];

        for (int offset = key.Length; offset < expanded.Length; offset += 4)
        {
            expanded.AsSpan(offset - 4, 4).CopyTo(word);
            int position = offset % key.Length;

            if (position == 0)
            {
                byte first = word[0];
                word[0] = _tables.Field.Add(box[word[1]], rcon);
                word[1] = box[word[2]];
                word[2] = box[word[3]];
                word[3] = box[first];
                rcon = _tables.Field.Multiply(rcon, 2, _tables.Modulus);
            }
            else if (key.Length == 32 && position == 16)
            {
                for (int j = 0; j < 4; j++)
                {
                    word[j] = box[word[j]];
                }
            }

            for (int j = 0; j < 4; j++)
            {
                expanded[offset + j] = _tables.Field.Add(expanded[offset - key.Length + j], word[j]);
            }
        }

        var keys = new byte[rounds + 1][];
        for (int i = 0; i < keys.Length; i++)
        {
            keys[i] = expanded.AsSpan(i * _blockSize, _blockSize).ToArray();
        }

        return keys;
    }
}
