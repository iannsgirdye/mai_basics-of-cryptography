using Lab1.Cryptography.Interfaces;
using Lab3.Cryptography.Fields;

namespace Lab3.Cryptography.Algorithms.Rijndael;

public sealed class RijndaelRoundFunction : IRoundFunction
{
    private readonly RijndaelTables _tables;
    private readonly byte[][] _products = new byte[15][];

    public RijndaelRoundFunction(byte modulus = GaloisFieldService.AesModulus)
        : this(new RijndaelTables(modulus)) { }

    internal RijndaelRoundFunction(RijndaelTables tables)
    {
        _tables = tables;

        // Таблицы произведений на коэффициенты MixColumns и InvMixColumns.
        foreach (byte coefficient in new byte[] { 1, 2, 3, 9, 11, 13, 14 })
        {
            var products = new byte[256];
            for (int i = 0; i < products.Length; i++)
            {
                products[i] = tables.Field.Multiply((byte)i, coefficient, tables.Modulus);
            }

            _products[coefficient] = products;
        }
    }

    public byte[] Transform(byte[] block, byte[] roundKey)
    {
        ArgumentNullException.ThrowIfNull(block);
        ArgumentNullException.ThrowIfNull(roundKey);
        if (block.Length is not (16 or 24 or 32) || roundKey.Length != block.Length)
        {
            throw new ArgumentException("Блок и раундовый ключ должны иметь одинаковую длину 16, 24 или 32 байта");
        }

        byte[] state = (byte[])block.Clone();
        EncryptRound(state, roundKey, final: false);
        return state;
    }

    internal void EncryptRound(Span<byte> state, ReadOnlySpan<byte> key, bool final)
    {
        SubBytes(state, _tables.Forward);
        ShiftRows(state, inverse: false);
        if (!final)
        {
            MixColumns(state, [2, 3, 1, 1]);
        }

        AddRoundKey(state, key);
    }

    internal void DecryptRound(Span<byte> state, ReadOnlySpan<byte> key, bool final)
    {
        ShiftRows(state, inverse: true);
        SubBytes(state, _tables.Inverse);
        AddRoundKey(state, key);
        if (!final)
        {
            MixColumns(state, [14, 11, 13, 9]);
        }
    }

    internal void AddRoundKey(Span<byte> state, ReadOnlySpan<byte> key)
    {
        for (int i = 0; i < state.Length; i++)
        {
            state[i] = _tables.Field.Add(state[i], key[i]);
        }
    }

    private static void SubBytes(Span<byte> state, ReadOnlySpan<byte> box)
    {
        for (int i = 0; i < state.Length; i++)
        {
            state[i] = box[state[i]];
        }
    }

    private static void ShiftRows(Span<byte> state, bool inverse)
    {
        int columns = state.Length / 4;
        ReadOnlySpan<int> shifts = columns == 8 ? [0, 1, 3, 4] : [0, 1, 2, 3];
        Span<byte> row = stackalloc byte[8];

        // Состояние хранится по столбцам, индекс байта равен 4 * c + r.
        for (int r = 1; r < 4; r++)
        {
            int shift = inverse ? columns - shifts[r] : shifts[r];
            for (int c = 0; c < columns; c++)
            {
                row[c] = state[4 * c + r];
            }

            for (int c = 0; c < columns; c++)
            {
                state[4 * c + r] = row[(c + shift) % columns];
            }
        }
    }

    private void MixColumns(Span<byte> state, ReadOnlySpan<byte> coefficients)
    {
        Span<byte> column = stackalloc byte[4];
        for (int offset = 0; offset < state.Length; offset += 4)
        {
            state.Slice(offset, 4).CopyTo(column);
            for (int r = 0; r < 4; r++)
            {
                byte sum = 0;
                for (int j = 0; j < 4; j++)
                {
                    byte product = _products[coefficients[j]][column[(r + j) % 4]];
                    sum = _tables.Field.Add(sum, product);
                }

                state[offset + r] = sum;
            }
        }
    }
}
