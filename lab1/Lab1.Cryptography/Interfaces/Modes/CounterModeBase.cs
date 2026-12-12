using System.Numerics;
using Lab1.Cryptography.Core;
using Lab1.Cryptography.Interfaces;

namespace Lab1.Cryptography.Modes;

public abstract class CounterModeBase : BlockModeBase
{
    private readonly BigInteger _start;
    private readonly BigInteger _step;
    private readonly BigInteger _modulus;
    private readonly BigInteger _limit;
    private BigInteger _processed;

    protected CounterModeBase(ISymmetricCipher cipher, bool decrypt, CipherOptions options,
        BigInteger start, BigInteger step, int counterBytes, bool allowWrap)
        : base(cipher, decrypt, options, true)
    {
        _start = start;
        _step = step;
        _modulus = BigInteger.One << (counterBytes * 8);
        _limit = allowWrap ? _modulus : _modulus - start;
    }

    protected override byte[] Process(byte[] data, CancellationToken token)
    {
        int count = (int)(((long)data.Length + Size - 1) / Size);

        if (_processed + count > _limit)
        {
            throw new InvalidOperationException("Исчерпан диапазон счётчика");
        }

        var result = new byte[data.Length];
        BigInteger first = _processed;

        ForBlocks(data.Length, true, token, i =>
        {
            var value = (_start + (first + i) * _step) % _modulus;
            var encoded = value.ToByteArray(isUnsigned: true, isBigEndian: true);
            var counter = new byte[Size];

            encoded.CopyTo(counter, Size - encoded.Length);
            XorInto(Block(data, i), Cipher.EncryptBlock(counter), result, i * Size);
        });
        _processed += count;

        return result;
    }
}
