using System.Buffers.Binary;
using System.Security.Cryptography;
using CP.Cryptography.Algorithms.RC5;
using CP.Cryptography.Algorithms.Serpent;
using Lab1.Cryptography.Core;
using Lab1.Cryptography.Enums;
using Lab1.Cryptography.Interfaces;
using PaddingMode = Lab1.Cryptography.Enums.PaddingMode;

namespace CP.Cryptography;

public enum CipherKind : byte
{
    Rc5 = 1,
    Serpent = 2
}

public sealed record FileParameters(CipherKind Algorithm, int KeyBytes, long OriginalLength);

public static class FileCipher
{
    private const int BufferSize = 64 * 1024;
    private const int PrefixSize = 32;
    private const int TagSize = 32;
    private const byte Cbc = 1;
    private const byte Pkcs7 = 1;

    public static bool ValidKeySize(CipherKind kind, int size) => kind switch
    {
        CipherKind.Rc5 => size == 16,
        CipherKind.Serpent => size is 16 or 24 or 32,
        _ => false
    };

    private static int BlockSize(CipherKind kind) => kind == CipherKind.Rc5 ? 8 : 16;

    private static byte[] CreateHeader(CipherKind kind, int keyBytes, long length)
    {
        var header = new byte[PrefixSize + BlockSize(kind)];
        "CP01"u8.CopyTo(header);
        header[4] = (byte)kind;
        header[5] = (byte)keyBytes;
        header[6] = Cbc;
        header[7] = Pkcs7;
        BinaryPrimitives.WriteInt64LittleEndian(header.AsSpan(8), length);
        RandomNumberGenerator.Fill(header.AsSpan(16)); // Соль (16 байт) и IV.

        return header;
    }

    private static async Task<byte[]> ReadHeaderAsync(FileStream file, CancellationToken token)
    {
        var prefix = new byte[PrefixSize];
        await file.ReadExactlyAsync(prefix, token);
        var kind = (CipherKind)prefix[4];

        if (!prefix.AsSpan(0, 4).SequenceEqual("CP01"u8) || !ValidKeySize(kind, prefix[5])
            || prefix[6] != Cbc || prefix[7] != Pkcs7)
        {
            throw new InvalidDataException("Неизвестный формат файла или повреждённый заголовок");
        }

        int size = BlockSize(kind);
        long length = BinaryPrimitives.ReadInt64LittleEndian(prefix.AsSpan(8));
        long encrypted = file.Length - PrefixSize - size - TagSize;

        if (length < 0 || encrypted <= length || encrypted % size != 0 || encrypted - length > size)
        {
            throw new InvalidDataException("Длина файла не соответствует заголовку");
        }

        var header = new byte[PrefixSize + size];
        prefix.CopyTo(header, 0);
        await file.ReadExactlyAsync(header.AsMemory(PrefixSize), token);

        return header;
    }

    // При предварительном просмотре эти данные используются только для запроса ключа.
    public static async Task<FileParameters> InspectAsync(string path, CancellationToken token = default)
    {
        await using var file = Open(path);
        byte[] header = await ReadHeaderAsync(file, token);

        return new FileParameters((CipherKind)header[4], header[5],
            BinaryPrimitives.ReadInt64LittleEndian(header.AsSpan(8)));
    }

    private static FileStream Open(string path) => new(path, FileMode.Open, FileAccess.Read,
        FileShare.Read, BufferSize, FileOptions.Asynchronous | FileOptions.SequentialScan);

    private static FileStream Create(string path) => new(path, FileMode.CreateNew, FileAccess.Write,
        FileShare.None, BufferSize, FileOptions.Asynchronous | FileOptions.SequentialScan);

    private static byte[] Derive(byte[] key, byte[] header)
    {
        ArgumentNullException.ThrowIfNull(key);

        if (key.Length != header[5])
        {
            throw new ArgumentException("Неподходящая длина ключа", nameof(key));
        }

        var material = new byte[key.Length + TagSize];
        HKDF.DeriveKey(HashAlgorithmName.SHA256, key, material, header.AsSpan(16, 16), header.AsSpan(0, 8));

        return material;
    }

    private static CipherContext Context(byte[] header, byte[] material)
    {
        ISymmetricCipher cipher = (CipherKind)header[4] == CipherKind.Rc5 ? new Rc5Cipher() : new SerpentCipher();
        var key = material[..header[5]];

        try
        {
            return new CipherContext(cipher, key, EncryptionMode.CBC, PaddingMode.PKCS7, header[PrefixSize..],
                new CipherOptions { BufferSize = BufferSize });
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private static async Task<byte[]> CopyAndTagAsync(FileStream input, FileStream output, long remaining,
        byte[] header, byte[] material, CancellationToken token)
    {
        using var mac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, material.AsSpan(header[5]));
        mac.AppendData(header);
        var buffer = new byte[BufferSize];

        while (remaining > 0)
        {
            int count = (int)Math.Min(remaining, buffer.Length);
            await input.ReadExactlyAsync(buffer.AsMemory(0, count), token);
            mac.AppendData(buffer, 0, count);
            await output.WriteAsync(buffer.AsMemory(0, count), token);
            remaining -= count;
        }

        return mac.GetHashAndReset();
    }

    public static async Task EncryptAsync(string source, string destination, CipherKind kind, byte[] key,
        CancellationToken token = default)
    {
        ArgumentNullException.ThrowIfNull(key);

        if (!ValidKeySize(kind, key.Length))
        {
            throw new ArgumentException("Неверный алгоритм или длина ключа", nameof(key));
        }

        await using var original = Open(source);
        byte[] header = CreateHeader(kind, key.Length, original.Length);
        byte[] material = Derive(key, header);
        string body = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
        string staged = destination + "." + Guid.NewGuid().ToString("N") + ".tmp";

        try
        {
            await Context(header, material).EncryptAsync(source, body, token);
            await using var encrypted = Open(body);
            await using (var output = Create(staged))
            {
                await output.WriteAsync(header, token);
                byte[] tag = await CopyAndTagAsync(encrypted, output, encrypted.Length, header, material, token);
                await output.WriteAsync(tag, token);
            }

            token.ThrowIfCancellationRequested();
            File.Move(staged, destination);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(material);
            File.Delete(body);
            File.Delete(staged);
        }
    }

    public static async Task DecryptAsync(string source, string destination, byte[] key, CancellationToken token = default)
    {
        await using var file = Open(source);
        var header = await ReadHeaderAsync(file, token);
        byte[] material = Derive(key, header);
        string body = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
        string staged = destination + "." + Guid.NewGuid().ToString("N") + ".tmp";

        try
        {
            await using (var output = Create(body))
            {
                var tag = await CopyAndTagAsync(file, output, file.Length - header.Length - TagSize,
                    header, material, token);
                var expected = new byte[TagSize];
                await file.ReadExactlyAsync(expected, token);

                if (!CryptographicOperations.FixedTimeEquals(tag, expected))
                {
                    throw new InvalidDataException("Неверный ключ или файл повреждён");
                }
            }

            await Context(header, material).DecryptAsync(body, staged, token);

            if (new FileInfo(staged).Length != BinaryPrimitives.ReadInt64LittleEndian(header.AsSpan(8)))
            {
                throw new InvalidDataException("Неверная длина восстановленного файла");
            }

            token.ThrowIfCancellationRequested();
            File.Move(staged, destination);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(material);
            File.Delete(body);
            File.Delete(staged);
        }
    }
}
