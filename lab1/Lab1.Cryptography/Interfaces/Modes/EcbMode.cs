using Lab1.Cryptography.Core;
using Lab1.Cryptography.Interfaces;

namespace Lab1.Cryptography.Modes;

public sealed class EcbMode(ISymmetricCipher cipher, bool decrypt, CipherOptions options)
    : BlockModeBase(cipher, decrypt, options)
{
    protected override byte[] Process(byte[] data, CancellationToken token)
    {
        var result = new byte[data.Length];

        ForBlocks(data.Length, true, token, i =>
        {
            var block = Block(data, i);

            (Decrypt ? Cipher.DecryptBlock(block) : Cipher.EncryptBlock(block)).CopyTo(result, i * Size);
        });

        return result;
    }
}
