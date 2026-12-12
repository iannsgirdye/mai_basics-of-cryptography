using Lab1.Cryptography.Core;
using Lab1.Cryptography.Interfaces;

namespace Lab1.Cryptography.Modes;

public sealed class PcbcMode(ISymmetricCipher cipher, bool decrypt, byte[] iv, CipherOptions options)
    : BlockModeBase(cipher, decrypt, options)
{
    private byte[] _feedback = (byte[])iv.Clone();

    protected override byte[] Process(byte[] data, CancellationToken token)
    {
        var result = new byte[data.Length];

        ForBlocks(data.Length, false, token, i =>
        {
            var block = Block(data, i);
            var output = Decrypt ? BitOperations.Xor(Cipher.DecryptBlock(block), _feedback)
                : Cipher.EncryptBlock(BitOperations.Xor(block, _feedback));

            output.CopyTo(result, i * Size);
            _feedback = BitOperations.Xor(block, output);
        });

        return result;
    }
}
