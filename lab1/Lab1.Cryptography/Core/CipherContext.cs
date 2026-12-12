using Lab1.Cryptography.Enums;
using Lab1.Cryptography.Interfaces;
using Lab1.Cryptography.Modes;
using Lab1.Cryptography.Paddings;

namespace Lab1.Cryptography.Core;

public sealed class CipherContext
{
    private readonly ISymmetricCipher _cipher;
    private readonly EncryptionMode _mode;
    private readonly PaddingMode _paddingMode;
    private readonly IPadding _padding;
    private readonly byte[]? _iv;
    private readonly CipherOptions _options;
    private readonly int _bufferSize;
    private readonly SemaphoreSlim _gate = new(1, 1);

    public CipherContext(ISymmetricCipher cipher, byte[] key, EncryptionMode mode,
        PaddingMode padding, byte[]? iv = null, params object[] additionalParameters)
    {
        ArgumentNullException.ThrowIfNull(cipher);
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(additionalParameters);

        if (!Enum.IsDefined(mode))
        {
            throw new ArgumentOutOfRangeException(nameof(mode));
        }

        if (!Enum.IsDefined(padding))
        {
            throw new ArgumentOutOfRangeException(nameof(padding));
        }

        if (cipher.BlockSize is < 2 or > 255 || cipher.BlockSize % 2 != 0)
        {
            throw new ArgumentException("Требуется чётный размер блока от 2 до 254 байт", nameof(cipher));
        }

        _options = additionalParameters.Length switch
        {
            0 => new CipherOptions(),
            1 when additionalParameters[0] is CipherOptions options => options,
            _ => throw new ArgumentException("Дополнительный параметр — один объект CipherOptions", nameof(additionalParameters))
        };

        _bufferSize = _options.BufferSize ?? cipher.BlockSize;

        if (_bufferSize < cipher.BlockSize || _bufferSize > 16 * 1024 * 1024)
        {
            throw new ArgumentOutOfRangeException(nameof(additionalParameters), "Буфер должен быть от одного блока до 16 МиБ");
        }

        if (_options.MaxDegreeOfParallelism is 0 or < -1)
        {
            throw new ArgumentOutOfRangeException(nameof(additionalParameters), "Неверная степень параллелизма");
        }

        if (!_options.UsePadding && mode is EncryptionMode.ECB or EncryptionMode.CBC or EncryptionMode.PCBC)
        {
            throw new ArgumentException("ECB/CBC/PCBC требуют выбранную набивку");
        }

        if (mode == EncryptionMode.ECB)
        {
            if (iv is not null)
            {
                throw new ArgumentException("ECB не использует IV", nameof(iv));
            }
        }
        else if (iv is null || iv.Length != cipher.BlockSize)
        {
            throw new ArgumentException("IV должен иметь размер одного блока", nameof(iv));
        }

        if (mode == EncryptionMode.RandomDelta && (iv![^1] & 1) == 0)
        {
            throw new ArgumentException("Random Delta требует нечётное приращение", nameof(iv));
        }

        _cipher = cipher;
        _mode = mode;
        _paddingMode = padding;
        _iv = iv is null ? null : (byte[])iv.Clone();
        _padding = padding switch
        {
            PaddingMode.Zeros => new ZerosPadding(),
            PaddingMode.ANSI_X923 => new AnsiX923Padding(),
            PaddingMode.PKCS7 => new Pkcs7Padding(),
            PaddingMode.ISO10126 => new Iso10126Padding(),
            _ => throw new ArgumentOutOfRangeException(nameof(padding))
        };
        _cipher.SetKey((byte[])key.Clone());
    }

    public Task<byte[]> EncryptAsync(byte[] data, CancellationToken cancellationToken = default)
        => TransformArrayAsync(Snapshot(data), false, null, cancellationToken);

    public Task<byte[]> DecryptAsync(byte[] data, CancellationToken cancellationToken = default)
        => TransformArrayAsync(Snapshot(data), true, null, cancellationToken);

    public Task<byte[]> DecryptAsync(byte[] data, long originalLength, CancellationToken cancellationToken = default)
        => TransformArrayAsync(Snapshot(data), true, originalLength, cancellationToken);

    public Task EncryptAsync(string inputPath, string outputPath, CancellationToken cancellationToken = default)
        => TransformFileAsync(inputPath, outputPath, false, null, cancellationToken);

    public Task DecryptAsync(string inputPath, string outputPath, CancellationToken cancellationToken = default)
        => TransformFileAsync(inputPath, outputPath, true, null, cancellationToken);

    public Task DecryptAsync(string inputPath, string outputPath, long originalLength,
        CancellationToken cancellationToken = default)
        => TransformFileAsync(inputPath, outputPath, true, originalLength, cancellationToken);

    private static byte[] Snapshot(byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);

        return (byte[])data.Clone();
    }

    private async Task<byte[]> TransformArrayAsync(byte[] data, bool decrypt, long? originalLength, CancellationToken token)
    {
        await _gate.WaitAsync(token).ConfigureAwait(false);

        try
        {
            return await Task.Run(() =>
            {
                token.ThrowIfCancellationRequested();

                if (decrypt)
                {
                    ValidateCiphertext(data.LongLength, originalLength);
                }

                var input = !decrypt && _options.UsePadding ? _padding.Pad(data, _cipher.BlockSize) : data;
                var mode = ModeFactory.Create(_mode, _cipher, decrypt, _iv, _options);
                var result = mode.Transform(input, token);

                token.ThrowIfCancellationRequested();

                return decrypt && _options.UsePadding ? _padding.Unpad(result, _cipher.BlockSize, originalLength) : result;
            }, token).ConfigureAwait(false);
        }
        finally { _gate.Release(); }
    }

    private void ValidateCiphertext(long length, long? originalLength)
    {
        if (!_options.UsePadding)
        {
            return;
        }

        if (length % _cipher.BlockSize != 0)
        {
            throw new InvalidDataException("Размер шифротекста не кратен блоку");
        }

        if (_paddingMode != PaddingMode.Zeros)
        {
            if (length == 0)
            {
                throw new InvalidDataException("В шифротексте отсутствует блок набивки");
            }

            return;
        }

        if (originalLength is null)
        {
            throw new ArgumentException("Для Zeros укажите исходную длину", nameof(originalLength));
        }

        if (originalLength < 0 || originalLength > length || length - originalLength >= _cipher.BlockSize)
        {
            throw new InvalidDataException("Исходная длина не согласуется с шифротекстом Zeros");
        }
    }

    private async Task TransformFileAsync(string inputPath, string outputPath,
        bool decrypt, long? originalLength, CancellationToken token)
    {
        string source = Path.GetFullPath(inputPath);
        string destination = Path.GetFullPath(outputPath);
        var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;

        if (source.Equals(destination, comparison))
        {
            throw new ArgumentException("Входной и выходной пути должны различаться");
        }

        string temporary = destination + "." + Guid.NewGuid().ToString("N") + ".tmp";

        await _gate.WaitAsync(token).ConfigureAwait(false);

        try
        {
            await using (var input = new FileStream(source, FileMode.Open, FileAccess.Read, FileShare.Read,
                4096, FileOptions.Asynchronous | FileOptions.SequentialScan))
            {
                if (decrypt)
                {
                    ValidateCiphertext(input.Length, originalLength);
                }

                await using var output = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write,
                                    FileShare.None, 4096, FileOptions.Asynchronous | FileOptions.SequentialScan);
                int size = _cipher.BlockSize;
                var buffer = new byte[_bufferSize / size * size];
                var mode = ModeFactory.Create(_mode, _cipher, decrypt, _iv, _options);
                long written = 0;

                while (true)
                {
                    int count = await input.ReadAtLeastAsync(buffer.AsMemory(), buffer.Length,
                        throwOnEndOfStream: false, token).ConfigureAwait(false);
                    bool final = input.Position == input.Length;
                    byte[] portion = buffer[..count];

                    if (!decrypt && final && _options.UsePadding)
                    {
                        portion = _padding.Pad(portion, size);
                    }

                    var transformed = await Task.Run(() => mode.Transform(portion, token), token).ConfigureAwait(false);

                    if (decrypt && final && _options.UsePadding)
                    {
                        transformed = _padding.Unpad(transformed, size, originalLength - written);
                    }

                    await output.WriteAsync(transformed, token).ConfigureAwait(false);
                    written += transformed.Length;

                    if (final)
                    {
                        break;
                    }
                }

                await output.FlushAsync(token).ConfigureAwait(false);
            }

            token.ThrowIfCancellationRequested();
            File.Move(temporary, destination, overwrite: true);
        }
        finally
        {
            try
            {
                if (File.Exists(temporary))
                {
                    File.Delete(temporary);
                }
            }
            finally { _gate.Release(); }
        }
    }
}
