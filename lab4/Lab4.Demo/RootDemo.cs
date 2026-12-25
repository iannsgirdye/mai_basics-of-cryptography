using System.Diagnostics;
using System.Text;
using Lab4.Cryptography;

namespace Lab4.Demo;

internal static class RootDemo
{
    internal const int Limit = 100_000;

    internal static void Show(int n, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var roots = new PrimitiveRoots(n);
        Console.WriteLine($"n = {n}, φ(n) = {roots.Totient}, корней — {roots.Count}");
        if (roots.Generator is not int g)
        {
            Console.WriteLine("Первообразных корней нет.");
            return;
        }

        Console.WriteLine($"Первый корень g = {g}. Все корни в порядке возрастания показателя i");
        foreach (int root in roots.Enumerate())
        {
            token.ThrowIfCancellationRequested();
            Console.Write($"{root} ");
        }

        Console.WriteLine();
    }

    internal static void Range(int limit, string? output, CancellationToken token)
    {
        if (limit is < 2 or > Limit)
        {
            throw new ArgumentOutOfRangeException(nameof(limit), $"Для диапазона укажите число от 2 до {Limit}");
        }

        if (output == null)
        {
            EnumerateRange(limit, null, token);
            return;
        }

        string file = Path.GetFullPath(output);
        if (File.Exists(file))
        {
            throw new IOException($"Файл уже существует — {file}");
        }

        string directory = Path.GetDirectoryName(file) ?? throw new ArgumentException("Укажите имя CSV-файла");
        Directory.CreateDirectory(directory);
        string temporary = Path.Combine(directory, Path.GetRandomFileName());
        var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write);
        try
        {
            using (stream)
            using (var writer = new StreamWriter(stream, new UTF8Encoding(false), 65536))
            {
                EnumerateRange(limit, writer, token);
            }

            token.ThrowIfCancellationRequested();
            File.Move(temporary, file, overwrite: false);
        }
        catch
        {
            File.Delete(temporary);
            throw;
        }

        Console.WriteLine($"Результаты сохранены в {file}");
    }

    private static void EnumerateRange(int limit, StreamWriter? writer, CancellationToken token)
    {
        var timer = Stopwatch.StartNew();
        long total = 0;
        int cyclic = 0;
        writer?.WriteLine("n;phi;count;roots");

        for (int n = 2; n <= limit; n++)
        {
            token.ThrowIfCancellationRequested();
            var group = new PrimitiveRoots(n);
            writer?.Write($"{n};{group.Totient};{group.Count};");
            int count = 0;
            foreach (int root in group.Enumerate())
            {
                if (writer != null)
                {
                    if (count > 0)
                    {
                        writer.Write(' ');
                    }

                    writer.Write(root);
                }

                count++;
            }

            writer?.WriteLine();
            if (count != group.Count)
            {
                throw new InvalidOperationException($"n = {n}, найдено {count} корней, ожидалось {group.Count}");
            }

            if (count > 0)
            {
                cyclic++;
            }

            total += count;
            if (n % 10_000 == 0)
            {
                Console.WriteLine($"Проверено до n = {n}, вычислено корней — {total}");
            }
        }

        writer?.Flush();
        Console.WriteLine($"Диапазон 2…{limit}. Модулей с корнями — {cyclic} из {limit - 1}.");
        Console.WriteLine($"Перечислено {total} корней за {timer.Elapsed.TotalSeconds:F2} с. Количества совпали.");
    }
}
