using Lab1.Cryptography.Core;
using Lab1.Cryptography.Interfaces;

namespace Lab1.Cryptography.Modes;

public abstract class BlockModeBase : IEncryptionMode
{
    protected readonly ISymmetricCipher Cipher;
    protected readonly bool Decrypt;
    protected readonly CipherOptions Options;

    protected int Size => Cipher.BlockSize;

    private readonly bool _allowPartial;
    private bool _finished;

    protected BlockModeBase(ISymmetricCipher cipher, bool decrypt, CipherOptions options, bool allowPartial = false)
    {
        Cipher = cipher;
        Decrypt = decrypt;
        Options = options;
        _allowPartial = allowPartial;
    }

    public byte[] Transform(byte[] data, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(data);

        if (_finished)
        {
            throw new InvalidOperationException("Неполный сегмент завершил сообщение");
        }

        if (!_allowPartial && data.Length % Size != 0)
        {
            throw new ArgumentException("Режим требует полные блоки");
        }

        cancellationToken.ThrowIfCancellationRequested();

        var result = Process(data, cancellationToken);

        _finished = data.Length % Size != 0;

        return result;
    }

    protected abstract byte[] Process(byte[] data, CancellationToken token);

    protected void ForBlocks(int length, bool independent, CancellationToken token, Action<int> process)
    {
        int count = (int)(((long)length + Size - 1) / Size);

        if (independent && Options.Parallelize && count > 1)
        {
            Parallel.For(0, count, new ParallelOptions
            {
                CancellationToken = token,
                MaxDegreeOfParallelism = Options.MaxDegreeOfParallelism
            }, process);
        }
        else
        {
            for (int i = 0; i < count; i++)
            {
                token.ThrowIfCancellationRequested();
                process(i);
            }
        }
    }

    protected byte[] Block(byte[] data, int index) => data[(index * Size)..Math.Min(data.Length, (index + 1) * Size)];

    protected static void XorInto(byte[] source, byte[] gamma, byte[] output, int offset)
    {
        for (int j = 0; j < source.Length; j++)
        {
            output[offset + j] = (byte)(source[j] ^ gamma[j]);
        }
    }
}
