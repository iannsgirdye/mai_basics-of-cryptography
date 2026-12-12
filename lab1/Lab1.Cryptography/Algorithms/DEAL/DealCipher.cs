using Lab1.Cryptography.Core;
using Lab1.Cryptography.Interfaces;

namespace Lab1.Cryptography.Algorithms.DEAL;

public sealed class DealCipher : ISymmetricCipher
{

    private readonly FeistelNetwork _network = new(new DealRoundKeyGenerator(),
        new DesRoundFunctionAdapter(), blockSize: 16, finalSwap: false, transformLeft: true);

    public int BlockSize => 16;

    public void SetKey(byte[] key) => _network.SetKey(key);

    public byte[] EncryptBlock(byte[] block) => _network.EncryptBlock(block);

    public byte[] DecryptBlock(byte[] block) => _network.DecryptBlock(block);
}
