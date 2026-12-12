using Lab1.Cryptography.Interfaces;

namespace Lab1.Cryptography.Core;

public sealed class FeistelNetwork : ISymmetricCipher
{
    private readonly IRoundKeyGenerator _keyGenerator;
    private readonly IRoundFunction _roundFunction;
    private readonly bool _finalSwap;
    private readonly bool _transformLeft;
    private byte[][]? _roundKeys;

    public int BlockSize
    {
        get;
    }

    public FeistelNetwork(IRoundKeyGenerator keyGenerator, IRoundFunction roundFunction,
        int blockSize = 8, bool finalSwap = true, bool transformLeft = false)
    {
        ArgumentNullException.ThrowIfNull(keyGenerator);
        ArgumentNullException.ThrowIfNull(roundFunction);

        if (blockSize <= 0 || blockSize % 2 != 0)
        {
            throw new ArgumentOutOfRangeException(nameof(blockSize));
        }

        _keyGenerator = keyGenerator;
        _roundFunction = roundFunction;
        BlockSize = blockSize;
        _finalSwap = finalSwap;
        _transformLeft = transformLeft;
    }

    public void SetKey(byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);

        var keys = _keyGenerator.GenerateRoundKeys((byte[])key.Clone());

        if (keys is null || keys.Length == 0 || keys.Any(k => k is null || k.Length == 0))
        {
            throw new ArgumentException("Генератор должен вернуть непустые раундовые ключи");
        }

        Volatile.Write(ref _roundKeys, keys.Select(k => (byte[])k.Clone()).ToArray());
    }

    public byte[] EncryptBlock(byte[] block) => Transform(block, false);

    public byte[] DecryptBlock(byte[] block) => Transform(block, true);

    private byte[] Transform(byte[] block, bool decrypt)
    {
        ArgumentNullException.ThrowIfNull(block);

        if (block.Length != BlockSize)
        {
            throw new ArgumentException("Неверный размер блока", nameof(block));
        }

        var keys = Volatile.Read(ref _roundKeys) ?? throw new InvalidOperationException("Ключ не установлен");
        int half = BlockSize / 2;
        var left = block[..half];
        var right = block[half..];

        if (_transformLeft)
        {
            (left, right) = (right, left);
        }

        if (decrypt && _finalSwap)
        {
            (left, right) = (right, left);
        }

        for (int i = 0; i < keys.Length; i++)
        {
            int round = decrypt ? keys.Length - 1 - i : i;
            var f = _roundFunction.Transform(decrypt ? left : right, keys[round]);

            if (f.Length != half)
            {
                throw new InvalidOperationException("Раундовая функция изменила размер половины");
            }

            if (decrypt)
            {
                (left, right) = (BitOperations.Xor(right, f), left);
            }
            else
            {
                (left, right) = (right, BitOperations.Xor(left, f));
            }
        }

        if (!decrypt && _finalSwap)
        {
            (left, right) = (right, left);
        }

        if (_transformLeft)
        {
            (left, right) = (right, left);
        }

        return [.. left, .. right];
    }
}
