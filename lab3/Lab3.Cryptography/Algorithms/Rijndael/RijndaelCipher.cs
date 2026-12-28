using Lab1.Cryptography.Interfaces;
using Lab3.Cryptography.Fields;

namespace Lab3.Cryptography.Algorithms.Rijndael;

public sealed class RijndaelCipher : ISymmetricCipher
{
    private readonly IRoundKeyGenerator _generator;
    private readonly RijndaelRoundFunction _round;
    private volatile byte[][]? _keys;

    public int BlockSize { get; }
    public byte Modulus { get; }

    public RijndaelCipher(int blockSize = 16, byte modulus = GaloisFieldService.AesModulus)
    {
        var tables = new RijndaelTables(modulus);
        _generator = new RijndaelRoundKeyGenerator(blockSize, tables);
        _round = new RijndaelRoundFunction(tables);
        BlockSize = blockSize;
        Modulus = modulus;
    }

    public void SetKey(byte[] key) => _keys = _generator.GenerateRoundKeys(key);

    public byte[] EncryptBlock(byte[] block)
    {
        var keys = GetKeys(block);
        byte[] state = (byte[])block.Clone();
        _round.AddRoundKey(state, keys[0]);

        for (int i = 1; i < keys.Length; i++)
        {
            _round.EncryptRound(state, keys[i], final: i == keys.Length - 1);
        }

        return state;
    }

    public byte[] DecryptBlock(byte[] block)
    {
        var keys = GetKeys(block);
        byte[] state = (byte[])block.Clone();
        _round.AddRoundKey(state, keys[^1]);

        for (int i = keys.Length - 2; i >= 0; i--)
        {
            _round.DecryptRound(state, keys[i], final: i == 0);
        }

        return state;
    }

    private byte[][] GetKeys(byte[] block)
    {
        ArgumentNullException.ThrowIfNull(block);
        if (block.Length != BlockSize)
        {
            throw new ArgumentException($"Ожидается блок длиной {BlockSize} байт", nameof(block));
        }

        return _keys ?? throw new InvalidOperationException("Сначала установите ключ методом SetKey");
    }
}
