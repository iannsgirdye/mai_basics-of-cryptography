using Lab1.Cryptography.Core;
using Lab1.Cryptography.Interfaces;

namespace Lab1.Cryptography.Modes;

public sealed class OfbMode(ISymmetricCipher cipher, bool decrypt, byte[] iv, CipherOptions options)
    : BlockModeBase(cipher, decrypt, options, true)
{
    private byte[] _gamma = (byte[])iv.Clone();

    protected override byte[] Process(byte[] data, CancellationToken token)
    {
        var result = new byte[data.Length];

        ForBlocks(data.Length, false, token, i =>
        {
            _gamma = Cipher.EncryptBlock(_gamma);
            XorInto(Block(data, i), _gamma, result, i * Size);
        });

        return result;
    }
}
