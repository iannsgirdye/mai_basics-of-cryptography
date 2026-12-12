using Lab1.Cryptography.Core;
using Lab1.Cryptography.Interfaces;

namespace Lab1.Cryptography.Modes;

public sealed class CbcMode(ISymmetricCipher cipher, bool decrypt, byte[] iv, CipherOptions options)
    : BlockModeBase(cipher, decrypt, options)
{
    private byte[] _previous = (byte[])iv.Clone();

    protected override byte[] Process(byte[] data, CancellationToken token)
    {
        var result = new byte[data.Length];
        var previousBatch = _previous;

        ForBlocks(data.Length, Decrypt, token, i =>
        {
            var block = Block(data, i);

            if (Decrypt)
            {
                var previous = i == 0 ? previousBatch : Block(data, i - 1);

                XorInto(Cipher.DecryptBlock(block), previous, result, i * Size);
            }
            else
            {
                _previous = Cipher.EncryptBlock(BitOperations.Xor(block, _previous));
                _previous.CopyTo(result, i * Size);
            }
        });

        if (Decrypt && data.Length > 0)
        {
            _previous = data[^Size..];
        }

        return result;
    }
}
