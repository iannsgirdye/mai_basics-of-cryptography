using Lab1.Cryptography.Core;
using Lab1.Cryptography.Interfaces;

namespace Lab1.Cryptography.Algorithms.DES;

public sealed class DesCipher : ISymmetricCipher
{
    private readonly FeistelNetwork _network = new(new DesRoundKeyGenerator(), new DesRoundFunction());

    public int BlockSize => 8;

    public void SetKey(byte[] key) => _network.SetKey(key);

    public byte[] EncryptBlock(byte[] block) => Transform(block, false);

    public byte[] DecryptBlock(byte[] block) => Transform(block, true);

    private byte[] Transform(byte[] block, bool decrypt)
    {
        ArgumentNullException.ThrowIfNull(block);

        if (block.Length != BlockSize)
        {
            throw new ArgumentException("Размер блока DES — 8 байт", nameof(block));
        }

        var initial = BitOperations.Permute(block, DesTables.IP);
        var result = decrypt ? _network.DecryptBlock(initial) : _network.EncryptBlock(initial);

        return BitOperations.Permute(result, DesTables.FP);
    }
}
