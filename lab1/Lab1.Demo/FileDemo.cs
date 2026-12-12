using System.Text;
using Lab1.Cryptography.Algorithms.DEAL;
using Lab1.Cryptography.Algorithms.DES;
using Lab1.Cryptography.Core;
using Lab1.Cryptography.Enums;
using Lab1.Cryptography.Interfaces;
using RandomNumberGenerator = System.Security.Cryptography.RandomNumberGenerator;

namespace Lab1.Demo;

internal static class FileDemo
{
    internal static void PrintHelp()
    {
        Console.WriteLine("""
            Один файл: --file путь [параметры]
            Шифрование, расшифрование и побайтовое сравнение с выводом в консоль

            --algorithm DES|DEAL-128|DEAL-192|DEAL-256  По умолчанию DES
            --mode ECB|CBC|PCBC|CFB|OFB|CTR|RandomDelta  По умолчанию ECB
            --padding Zeros|ANSI_X923|PKCS7|ISO10126     По умолчанию PKCS7
            --key HEX          Ключ: 8/16/24/32 байта в зависимости от алгоритма
            --iv HEX           IV: 8 байт для DES, 16 для DEAL; для ECB не задаётся
            --buffer-size N    Размер файлового буфера в байтах; по умолчанию DES — 8, DEAL — 16
            --sequential       Отключить параллельную обработку блоков
            --output папка     Сохранить шифротекст и восстановленный файл в новой подпапке
            --help, -h         Показать справку

            Ключ и необходимый IV генерируются, если не заданы, и выводятся в консоль
            В RandomDelta IV задаёт нечётное приращение: последний байт должен быть нечётным
            Zeros использует длину исходного файла для точного восстановления конечных нулей
            Без --output промежуточные файлы удаляются после вывода результата

            Общая демонстрация: без аргументов или --demo [--output папка] [--file путь]
            В общей демонстрации --file добавляет файл к встроенным примерам
            """);
    }

    internal static async Task RunAsync(string[] args)
    {
        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        bool sequential = false;

        for (int i = 0; i < args.Length; i++)
        {
            string name = args[i];

            if (name == "--sequential" && !sequential)
            {
                sequential = true;
                continue;
            }

            if (name is not ("--file" or "--algorithm" or "--mode" or "--padding"
                or "--key" or "--iv" or "--output" or "--buffer-size"))
            {
                throw new ArgumentException($"Неизвестный или повторный параметр: {name}. Справка: --help");
            }

            if (i + 1 >= args.Length || args[i + 1].StartsWith("--", StringComparison.Ordinal))
            {
                throw new ArgumentException($"Не задано значение {name}");
            }

            if (!values.TryAdd(name, args[++i]))
            {
                throw new ArgumentException($"Параметр {name} задан повторно");
            }
        }

        if (!values.TryGetValue("--file", out string? path))
        {
            throw new ArgumentException("Укажите --file путь. Справка: --help");
        }

        string input = Path.GetFullPath(path);

        if (!File.Exists(input))
        {
            throw new FileNotFoundException("Нет входного файла", input);
        }

        string algorithm = values.GetValueOrDefault("--algorithm", "DES").ToUpperInvariant();
        int keySize = algorithm switch
        {
            "DES" => 8,
            "DEAL-128" => 16,
            "DEAL-192" => 24,
            "DEAL-256" => 32,
            _ => throw new ArgumentException("Алгоритм: DES, DEAL-128, DEAL-192 или DEAL-256")
        };

        EncryptionMode mode = ParseEnum<EncryptionMode>(values.GetValueOrDefault("--mode", "ECB"));
        PaddingMode padding = ParseEnum<PaddingMode>(values.GetValueOrDefault("--padding", "PKCS7"));
        byte[] key = values.TryGetValue("--key", out string? keyHex)
            ? ParseHex(keyHex, keySize, "Ключ")
            : RandomNumberGenerator.GetBytes(keySize);

        ISymmetricCipher cipher = algorithm == "DES" ? new DesCipher() : new DealCipher();
        byte[]? iv = null;

        if (values.TryGetValue("--iv", out string? ivHex))
        {
            if (mode == EncryptionMode.ECB)
            {
                throw new ArgumentException("ECB не использует IV");
            }

            iv = ParseHex(ivHex, cipher.BlockSize, "IV");
        }
        else if (mode != EncryptionMode.ECB)
        {
            iv = RandomNumberGenerator.GetBytes(cipher.BlockSize);

            if (mode == EncryptionMode.RandomDelta)
            {
                iv[^1] |= 1;
            }
        }

        int bufferSize = cipher.BlockSize;

        if (values.TryGetValue("--buffer-size", out string? bufferText)
            && !int.TryParse(bufferText, out bufferSize))
        {
            throw new ArgumentException("Размер буфера должен быть целым числом");
        }

        var options = new CipherOptions { BufferSize = bufferSize, Parallelize = !sequential };
        var context = new CipherContext(cipher, key, mode, padding, iv, options);
        long length = new FileInfo(input).Length;
        bool keepFiles = values.TryGetValue("--output", out string? outputParent);
        string directory = keepFiles
            ? Path.GetFullPath(Path.Combine(outputParent!, "file-" + Guid.NewGuid().ToString("N")))
            : Path.Combine(Path.GetTempPath(), "lab1-" + Guid.NewGuid().ToString("N"));

        Directory.CreateDirectory(directory);

        string encrypted = Path.Combine(directory, "ciphertext.bin");
        string restored = Path.Combine(directory, "restored.bin");

        try
        {
            await context.EncryptAsync(input, encrypted);

            if (padding == PaddingMode.Zeros)
            {
                await context.DecryptAsync(encrypted, restored, length);
            }
            else
            {
                await context.DecryptAsync(encrypted, restored);
            }

            bool equal = await EqualFilesAsync(input, restored);

            Console.WriteLine($"Файл: {input}");
            Console.WriteLine($"Алгоритм: {algorithm}; режим: {mode}; набивка: {padding}");
            Console.WriteLine($"Ключ HEX: {Convert.ToHexString(key)}");
            Console.WriteLine($"IV HEX: {(iv is null ? "не используется" : Convert.ToHexString(iv))}");
            Console.WriteLine($"Буфер: {bufferSize} байт; параллельность: {options.Parallelize}");
            Console.WriteLine($"Размеры: {length} → {new FileInfo(encrypted).Length} → {new FileInfo(restored).Length} байт");

            await PrintFileAsync("Исходные данные", input, true);
            await PrintFileAsync("Шифротекст", encrypted, false);
            await PrintFileAsync("Восстановленные данные", restored, true);

            Console.WriteLine($"Побайтовое совпадение: {(equal ? "OK" : "ОШИБКА")}");

            if (keepFiles)
            {
                Console.WriteLine($"Шифротекст: {encrypted}");
                Console.WriteLine($"Восстановленный файл: {restored}");
            }

            if (!equal)
            {
                throw new InvalidOperationException("Восстановленный файл отличается от исходного");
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

    private static T ParseEnum<T>(string text) where T : struct, Enum
    {
        if (!Enum.GetNames<T>().Contains(text, StringComparer.OrdinalIgnoreCase))
        {
            throw new ArgumentException($"Недопустимое значение {text}. Варианты: {string.Join(", ", Enum.GetNames<T>())}");
        }

        return Enum.Parse<T>(text, true);
    }

    private static byte[] ParseHex(string text, int length, string name)
    {
        if (text.Length != length * 2 || text.Any(character => !Uri.IsHexDigit(character)))
        {
            throw new ArgumentException($"{name}: требуется {length * 2} шестнадцатеричных цифр без пробелов и 0x");
        }

        return Convert.FromHexString(text);
    }

    private static async Task PrintFileAsync(string label, string path, bool printText)
    {
        Console.Write($"{label}, HEX: ");

        await using (var stream = File.OpenRead(path))
        {
            var buffer = new byte[4096];
            int count;

            while ((count = await stream.ReadAsync(buffer)) > 0)
            {
                Console.Write(Convert.ToHexString(buffer.AsSpan(0, count)));
            }

            if (stream.Length == 0)
            {
                Console.Write("(пусто)");
            }
        }

        Console.WriteLine();

        if (!printText)
        {
            return;
        }

        Console.Write($"{label}, UTF-8 (управляющие символы экранированы): ");

        using var reader = new StreamReader(path, Encoding.UTF8, detectEncodingFromByteOrderMarks: false);
        var characters = new char[4096];
        int read;

        while ((read = await reader.ReadAsync(characters)) > 0)
        {
            var text = new StringBuilder();

            foreach (char character in characters.AsSpan(0, read))
            {
                text.Append(character switch
                {
                    '\\' => "\\\\",
                    '\0' => "\\0",
                    '\n' => "\\n",
                    '\r' => "\\r",
                    '\t' => "\\t",
                    _ when char.IsControl(character) => $"\\u{(int)character:X4}",
                    _ => character.ToString()
                });
            }

            Console.Write(text);
        }

        Console.WriteLine();
    }

    internal static async Task<bool> EqualFilesAsync(string first, string second)
    {
        await using var a = File.OpenRead(first);
        await using var b = File.OpenRead(second);

        if (a.Length != b.Length)
        {
            return false;
        }

        var left = new byte[65536];
        var right = new byte[65536];

        while (true)
        {
            int count = await a.ReadAtLeastAsync(left, left.Length, false);
            int other = await b.ReadAtLeastAsync(right, right.Length, false);

            if (count != other || !left.AsSpan(0, count).SequenceEqual(right.AsSpan(0, other)))
            {
                return false;
            }

            if (count == 0)
            {
                return true;
            }
        }
    }
}
