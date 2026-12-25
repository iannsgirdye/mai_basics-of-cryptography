using System.Text.Json;
using Lab1.Cryptography.Core;
using Lab1.Cryptography.Enums;
using Lab1.Demo;
using Lab3.Cryptography.Algorithms.Rijndael;
using RandomNumberGenerator = System.Security.Cryptography.RandomNumberGenerator;

namespace Lab3.Demo;

internal static class FileDemo
{
    private const int DefaultBuffer = 65536;

    private sealed record Settings(int BlockSize, byte Modulus, EncryptionMode Mode, PaddingMode Padding)
    {
        internal CipherContext CreateContext(byte[] key, byte[]? iv, CipherOptions options) =>
            new(new RijndaelCipher(BlockSize, Modulus), key, Mode, Padding, iv, options);

        internal byte[]? NewIV()
        {
            if (Mode == EncryptionMode.ECB)
            {
                return null;
            }

            byte[] iv = RandomNumberGenerator.GetBytes(BlockSize);
            if (Mode == EncryptionMode.RandomDelta)
            {
                iv[^1] |= 1;
            }

            return iv;
        }
    }

    internal static async Task RunSingleAsync(Dictionary<string, string> args)
    {
        if (!args.TryGetValue("--file", out string? path))
        {
            throw new ArgumentException("Укажите --file путь. См. --help");
        }

        string input = CheckFile(path);
        var settings = new Settings(
            Arguments.SizeInBytes(args.GetValueOrDefault("--block-size", "128")),
            Arguments.HexByte(args.GetValueOrDefault("--modulus", "1B")),
            Arguments.EnumValue<EncryptionMode>(args.GetValueOrDefault("--mode", "ECB")),
            Arguments.EnumValue<PaddingMode>(args.GetValueOrDefault("--padding", "PKCS7")));

        byte[]? suppliedKey = args.TryGetValue("--key", out string? keyHex) ? Convert.FromHexString(keyHex) : null;
        int keySize = args.TryGetValue("--key-size", out string? bits)
            ? Arguments.SizeInBytes(bits) : suppliedKey?.Length ?? 16;

        if (keySize is not (16 or 24 or 32) || (suppliedKey != null && suppliedKey.Length != keySize))
        {
            throw new ArgumentException("Ключ должен содержать 16, 24 или 32 байта и соответствовать --key-size");
        }

        byte[] key = suppliedKey ?? RandomNumberGenerator.GetBytes(keySize);
        byte[]? iv = args.TryGetValue("--iv", out string? ivHex) ? Convert.FromHexString(ivHex) : settings.NewIV();
        var options = new CipherOptions
        {
            BufferSize = args.TryGetValue("--buffer-size", out string? size) ? int.Parse(size) : DefaultBuffer,
            Parallelize = !args.ContainsKey("--sequential")
        };

        var context = settings.CreateContext(key, iv, options);
        bool keepFiles = args.TryGetValue("--output", out string? folder);
        string directory = NewDirectory(folder ?? Path.GetTempPath());
        string encrypted = Path.Combine(directory, "ciphertext.bin");
        string restored = Path.Combine(directory, "restored-" + Path.GetFileName(input));

        try
        {
            await VerifyFileAsync(context, settings.Padding, input, encrypted, restored);
            Console.WriteLine($"Rijndael   блок {settings.BlockSize * 8} бит   ключ {keySize * 8} бит   модуль 0x1{settings.Modulus:X2}");
            Console.WriteLine($"Режим {settings.Mode}   набивка {settings.Padding}");
            Console.WriteLine($"Ключ HEX   {Convert.ToHexString(key)}");
            Console.WriteLine($"IV HEX     {(iv is null ? "не используется" : Convert.ToHexString(iv))}");
            await PrintPreviewAsync("Исходный файл", input);
            await PrintPreviewAsync("Шифротекст", encrypted);
            await PrintPreviewAsync("Восстановленный файл", restored);
            Console.WriteLine("Побайтовое совпадение — OK");

            if (keepFiles)
            {
                Console.WriteLine($"Результаты   {directory}");
            }
        }
        finally
        {
            if (!keepFiles)
            {
                File.Delete(encrypted);
                File.Delete(restored);
                Directory.Delete(directory);
            }
        }
    }

    internal static async Task RunAllAsync(string[] args)
    {
        var inputs = new List<string>();
        string? folder = null;
        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--output" when folder == null:
                    folder = Arguments.ReadValue(args, ref i);
                    break;
                case "--file":
                    inputs.Add(CheckFile(Arguments.ReadValue(args, ref i)));
                    break;
                default:
                    throw new ArgumentException("Использование — --demo [--output папка] [--file путь]...");
            }
        }

        string output = NewDirectory(folder ?? "demo-output");
        string samples = Path.Combine(output, "samples");
        inputs.AddRange(await SampleFiles.CreateAsync(samples));
        await File.WriteAllTextAsync(Path.Combine(samples, "text.txt"), "Лабораторная №3. Rijndael. UTF-8 и нулевой байт.\0");

        var data = new byte[257];
        new Random(2026).NextBytes(data);
        data[^1] = 0;
        var options = new CipherOptions { BufferSize = DefaultBuffer };
        var manifest = new List<object>();
        int arrayCount = 0;
        int[] sizes = [16, 24, 32];
        byte[] moduli = [0x1B, 0x1D, 0x2B];

        foreach (int blockSize in sizes)
        foreach (int keySize in sizes)
        {
            foreach (EncryptionMode mode in Enum.GetValues<EncryptionMode>())
            foreach (PaddingMode padding in Enum.GetValues<PaddingMode>())
            {
                byte modulus = moduli[arrayCount % moduli.Length];
                var settings = new Settings(blockSize, modulus, mode, padding);
                byte[] key = RandomNumberGenerator.GetBytes(keySize);
                var context = settings.CreateContext(key, settings.NewIV(), options);
                byte[] ciphertext = await context.EncryptAsync(data);
                byte[] recovered = padding == PaddingMode.Zeros
                    ? await context.DecryptAsync(ciphertext, data.Length)
                    : await context.DecryptAsync(ciphertext);

                if (!data.AsSpan().SequenceEqual(recovered))
                {
                    throw new InvalidDataException($"Не совпал массив для {settings}");
                }

                arrayCount++;
                string directory = Path.Combine(output, $"B{blockSize * 8}-K{keySize * 8}",
                    mode.ToString(), $"{padding}-{modulus:X2}");
                Directory.CreateDirectory(directory);

                for (int i = 0; i < inputs.Count; i++)
                {
                    string input = inputs[i];
                    string name = Path.GetFileName(input);
                    string encrypted = Path.Combine(directory, $"{i:D2}-{name}.encrypted");
                    string restored = Path.Combine(directory, $"{i:D2}-restored-{name}");
                    byte[]? iv = settings.NewIV();
                    var fileContext = settings.CreateContext(key, iv, options);
                    await VerifyFileAsync(fileContext, padding, input, encrypted, restored);
                    manifest.Add(new
                    {
                        BlockBits = blockSize * 8, KeyBits = keySize * 8, Modulus = modulus.ToString("X2"),
                        Mode = mode.ToString(), Padding = padding.ToString(),
                        Key = Convert.ToHexString(key), IV = iv == null ? null : Convert.ToHexString(iv),
                        Input = input, Ciphertext = encrypted, Restored = restored, OriginalLength = new FileInfo(input).Length
                    });
                }
            }

            Console.WriteLine($"Блок {blockSize * 8}, ключ {keySize * 8} бит   7 режимов × 4 набивки — OK");
        }

        await File.WriteAllTextAsync(Path.Combine(output, "manifest.json"),
            JsonSerializer.Serialize(manifest, new JsonSerializerOptions { WriteIndented = true }));
        Console.WriteLine($"Проверено массивов {arrayCount}, файлов {manifest.Count}. Все восстановлены побайтно.");
        Console.WriteLine($"Результаты   {output}");
    }

    private static string CheckFile(string path) => File.Exists(path)
        ? Path.GetFullPath(path) : throw new FileNotFoundException($"Нет входного файла «{path}»");

    private static string NewDirectory(string folder) =>
        Directory.CreateDirectory(Path.Combine(folder, $"lab3-{Guid.NewGuid():N}")).FullName;

    private static async Task PrintPreviewAsync(string label, string path)
    {
        await using var file = File.OpenRead(path);
        var buffer = new byte[64];
        int count = await file.ReadAtLeastAsync(buffer, buffer.Length, throwOnEndOfStream: false);
        Console.WriteLine($"{label} ({file.Length} байт)   {Convert.ToHexString(buffer.AsSpan(0, count))}{(file.Length > count ? "…" : "")}");
    }

    private static async Task VerifyFileAsync(CipherContext context, PaddingMode padding,
        string input, string encrypted, string restored)
    {
        long length = new FileInfo(input).Length;
        await context.EncryptAsync(input, encrypted);
        if (padding == PaddingMode.Zeros)
        {
            await context.DecryptAsync(encrypted, restored, length);
        }
        else
        {
            await context.DecryptAsync(encrypted, restored);
        }

        await using var original = File.OpenRead(input);
        await using var result = File.OpenRead(restored);
        var left = new byte[8192];
        var right = new byte[8192];
        while (true)
        {
            int count = await original.ReadAtLeastAsync(left, left.Length, false);
            int other = await result.ReadAtLeastAsync(right, right.Length, false);
            if (count != other || !left.AsSpan(0, count).SequenceEqual(right.AsSpan(0, other)))
            {
                throw new InvalidDataException($"Файл «{input}» восстановлен с ошибкой");
            }

            if (count == 0)
            {
                return;
            }
        }
    }
}
