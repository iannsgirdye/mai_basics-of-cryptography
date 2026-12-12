using RandomNumberGenerator = System.Security.Cryptography.RandomNumberGenerator;
using System.Text.Json;
using Lab1.Cryptography.Algorithms.DES;
using Lab1.Cryptography.Algorithms.DEAL;
using Lab1.Cryptography.Core;
using Lab1.Cryptography.Enums;
using Lab1.Cryptography.Interfaces;
using Lab1.Demo;

Console.OutputEncoding = System.Text.Encoding.UTF8;

try
{
    if (args.Contains("--help") || args.Contains("-h"))
    {
        FileDemo.PrintHelp();
        return;
    }

    if (args.Length > 0 && args[0] != "--demo")
    {
        await FileDemo.RunAsync(args);
        return;
    }

    if (args.Length > 0)
    {
        args = args[1..];
    }

    string outputParent = Path.Combine("lab1", "demo-output");
    var suppliedFiles = new List<string>();

    for (int i = 0; i < args.Length; i++)
    {
        if (args[i] == "--output" && i + 1 < args.Length)
        {
            outputParent = args[++i];
        }
        else if (args[i] == "--file" && i + 1 < args.Length)
        {
            suppliedFiles.Add(Path.GetFullPath(args[++i]));
        }
        else
        {
            throw new ArgumentException("Использование: --demo [--output папка] [--file путь]...; справка: --help");
        }
    }

    foreach (string file in suppliedFiles)
    {
        if (!File.Exists(file))
        {
            throw new FileNotFoundException("Нет входного файла", file);
        }
    }

    string output = Path.GetFullPath(Path.Combine(
        outputParent,
        DateTime.Now.ToString("yyyyMMdd-HHmmss") + "-" + Guid.NewGuid().ToString("N")[..8]));
    Directory.CreateDirectory(output);

    var sampleFiles = await SampleFiles.CreateAsync(Path.Combine(output, "samples"));
    string[] inputs = [.. sampleFiles, .. suppliedFiles];

    var randomData = new byte[257];
    new Random(2026).NextBytes(randomData);
    randomData[^1] = 0;

    var manifest = new List<DemoRecord>();
    int arrayChecks = 0, fileChecks = 0;

    foreach (var algorithm in new[] { ("DES", 8), ("DEAL-128", 16), ("DEAL-192", 24), ("DEAL-256", 32) })
    {
        foreach (EncryptionMode mode in Enum.GetValues<EncryptionMode>())
        {
            foreach (PaddingMode padding in Enum.GetValues<PaddingMode>())
            {
                byte[] key = RandomNumberGenerator.GetBytes(algorithm.Item2);
                var (context, _) = CreateContext(algorithm.Item1, key, mode, padding);

                var ciphertext = await context.EncryptAsync(randomData);
                var recovered = padding == PaddingMode.Zeros
                    ? await context.DecryptAsync(ciphertext, randomData.Length)
                    : await context.DecryptAsync(ciphertext);

                if (!recovered.AsSpan().SequenceEqual(randomData))
                {
                    throw new InvalidOperationException("Не совпал массив");
                }

                arrayChecks++;

                string directory = Path.Combine(output, algorithm.Item1, mode.ToString(), padding.ToString());
                Directory.CreateDirectory(directory);

                for (int i = 0; i < inputs.Length; i++)
                {
                    string input = inputs[i];
                    string encrypted = Path.Combine(directory, $"{i:D2}-{Path.GetFileName(input)}.encrypted");
                    string restored = Path.Combine(directory, $"{i:D2}-restored-{Path.GetFileName(input)}");
                    long length = new FileInfo(input).Length;

                    var (fileContext, iv) = CreateContext(algorithm.Item1, key, mode, padding);
                    await fileContext.EncryptAsync(input, encrypted);

                    if (padding == PaddingMode.Zeros)
                    {
                        await fileContext.DecryptAsync(encrypted, restored, length);
                    }
                    else
                    {
                        await fileContext.DecryptAsync(encrypted, restored);
                    }

                    if (!await FileDemo.EqualFilesAsync(input, restored))
                    {
                        throw new InvalidOperationException($"Не совпал файл {input}");
                    }

                    manifest.Add(new(
                        algorithm.Item1,
                        mode.ToString(),
                        padding.ToString(),
                        Convert.ToHexString(key),
                        iv is null ? null : Convert.ToHexString(iv),
                        input,
                        encrypted,
                        restored,
                        length));
                    fileChecks++;
                }
            }

            Console.WriteLine($"{algorithm.Item1,-8} {mode,-12}: 4 набивки, массивы и {inputs.Length} файлов — OK");
        }
    }

    await File.WriteAllTextAsync(
        Path.Combine(output, "manifest.json"),
        JsonSerializer.Serialize(manifest, new JsonSerializerOptions { WriteIndented = true }));

    Console.WriteLine("Граничные случаи в ECB/Zeros: исходный → зашифрованный → восстановленный размер, байты результата");

    foreach (var record in manifest.Where(record => record.Mode == nameof(EncryptionMode.ECB)
        && record.Padding == nameof(PaddingMode.Zeros)
        && Path.GetFileName(record.Input) is "empty.bin" or "ascii-zero.txt" or "null-byte.bin"))
    {
        byte[] restored = await File.ReadAllBytesAsync(record.Restored);
        string hex = restored.Length == 0 ? "(пусто)" : Convert.ToHexString(restored);

        Console.WriteLine($"{record.Algorithm,-8} {Path.GetFileName(record.Input),-14}: {record.OriginalLength} → {new FileInfo(record.Ciphertext).Length} → {restored.Length} байт; {hex}");
    }

    Console.WriteLine($"Проверено массивов: {arrayChecks}; файлов: {fileChecks}. Все восстановлены побайтно");
    Console.WriteLine($"Результаты и метаданные Zeros: {output}");
}
catch (Exception exception)
{
    Console.Error.WriteLine(exception.Message.TrimEnd('.'));
    Environment.ExitCode = 1;
}

static (CipherContext Context, byte[]? Iv) CreateContext(
    string algorithm,
    byte[] key,
    EncryptionMode mode,
    PaddingMode padding)
{
    ISymmetricCipher cipher = algorithm == "DES" ? new DesCipher() : new DealCipher();
    byte[]? iv = mode == EncryptionMode.ECB ? null : RandomNumberGenerator.GetBytes(cipher.BlockSize);

    if (mode == EncryptionMode.RandomDelta)
    {
        iv![^1] |= 1;
    }

    return (new CipherContext(cipher, key, mode, padding, iv), iv);
}

internal sealed record DemoRecord(
    string Algorithm,
    string Mode,
    string Padding,
    string Key,
    string? IV,
    string Input,
    string Ciphertext,
    string Restored,
    long OriginalLength);
