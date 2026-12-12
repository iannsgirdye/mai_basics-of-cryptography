using Lab1.Cryptography.Core;
using Lab1.Cryptography.Interfaces;

namespace Lab1.Cryptography.Modes;

public sealed class CfbMode(ISymmetricCipher cipher, bool decrypt, byte[] iv, CipherOptions options)
    : BlockModeBase(cipher, decrypt, options, true)
{
    private byte[] _previous = (byte[])iv.Clone();

    protected override byte[] Process(byte[] data, CancellationToken token)
    {
        var result = new byte[data.Length];
        var previousBatch = _previous;

        ForBlocks(data.Length, Decrypt, token, i =>
        {
            var previous = Decrypt ? (i == 0 ? previousBatch : Block(data, i - 1)) : _previous;
            var block = Block(data, i);

            XorInto(block, Cipher.EncryptBlock(previous), result, i * Size);

            if (!Decrypt && block.Length == Size)
            {
                _previous = result[(i * Size)..((i + 1) * Size)];
            }
        });

        if (Decrypt && data.Length > 0 && data.Length % Size == 0)
        {
            _previous = data[^Size..];
        }

        return result;
    }
}
