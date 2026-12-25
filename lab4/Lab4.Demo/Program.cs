using System.Text;
using Lab4.Cryptography;
using Lab4.Demo;

Console.OutputEncoding = Encoding.UTF8;
using var stop = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) =>
{
    e.Cancel = true;
    stop.Cancel();
};

try
{
    string command = args.Length == 0 ? "--demo" : args[0];
    switch (command)
    {
        case "--help" or "-h" when args.Length == 1:
            Console.WriteLine("""
                --roots N                       Все первообразные корни для N ≥ 2
                --range N [--output файл.csv]   Перечислить корни для 2…N, N ≤ 100000
                --exchange [параметры]          Автоматически запустить Алису и Боба
                --alice [параметры]             Ожидать Боба до 60 с на 127.0.0.1
                --bob [--port N]                Подключиться к уже запущенной Алисе
                --demo                          Оба задания, как при запуске без аргументов

                Параметры Алисы и автоматического обмена
                --algorithm DES|Rijndael-128|Rijndael-192|Rijndael-256 (по умолчанию Rijndael-128)
                --message "текст"               До 4096 байт UTF-8
                --port N                        1…65535, вручную 40404, автоматически свободный порт

                CSV содержит все корни. Для N = 100000 потребуется более 1 ГБ.
                Без --output программа считает и проверяет корни без сохранения.
                Обмен учебный, без аутентификации. Используйте только тестовые сообщения.
                """);
            break;

        case "--roots" when args.Length == 2:
            RootDemo.Show(Number(args[1], "n", 2, int.MaxValue), stop.Token);
            break;

        case "--range" when args.Length >= 2:
            var range = Options(args[2..], "--output");
            RootDemo.Range(Number(args[1], "n", 2, RootDemo.Limit), range.GetValueOrDefault("--output"), stop.Token);
            break;

        case "--exchange" or "--alice" or "--bob":
            bool auto = command == "--exchange";
            var options = command == "--bob"
                ? Options(args[1..], "--port")
                : Options(args[1..], "--port", "--message", "--algorithm");
            int port = options.TryGetValue("--port", out string? value)
                ? Number(value, "--port", 1, 65535) : auto ? 0 : 40404;

            if (command == "--bob")
            {
                await ExchangeDemo.BobAsync(port, stop.Token);
                break;
            }

            Algorithm algorithm = options.GetValueOrDefault("--algorithm", "Rijndael-128").ToUpperInvariant() switch
            {
                "DES" => Algorithm.DES,
                "RIJNDAEL-128" => Algorithm.Rijndael128,
                "RIJNDAEL-192" => Algorithm.Rijndael192,
                "RIJNDAEL-256" => Algorithm.Rijndael256,
                _ => throw new ArgumentException("Выберите DES, Rijndael-128, Rijndael-192 или Rijndael-256")
            };
            await ExchangeDemo.AliceAsync(algorithm, options.GetValueOrDefault("--message", "Привет, Боб!"),
                port, auto, stop.Token);
            break;

        case "--demo" when args.Length <= 1:
            RootDemo.Show(67, stop.Token);
            RootDemo.Range(RootDemo.Limit, null, stop.Token);
            foreach (var suite in Enum.GetValues<Algorithm>())
            {
                await ExchangeDemo.AliceAsync(suite, "Лабораторная работа №4", 0, true, stop.Token);
            }
            break;

        default:
            throw new ArgumentException("Проверьте команду и параметры. Справка — --help");
    }
}
catch (OperationCanceledException)
{
    Console.Error.WriteLine(stop.IsCancellationRequested ? "Выполнение прервано" : "Время ожидания истекло");
    Environment.ExitCode = 1;
}
catch (Exception exception)
{
    Console.Error.WriteLine(exception.Message);
    Environment.ExitCode = 1;
}

static int Number(string text, string name, int min, int max)
{
    if (!int.TryParse(text, out int number) || number < min || number > max)
    {
        throw new ArgumentException($"Для {name} укажите целое число от {min} до {max}");
    }

    return number;
}

static Dictionary<string, string> Options(string[] values, params string[] allowed)
{
    var options = new Dictionary<string, string>();
    for (int i = 0; i < values.Length; i += 2)
    {
        string name = values[i];
        if (!allowed.Contains(name) || options.ContainsKey(name))
        {
            throw new ArgumentException($"Неизвестный или повторный параметр {name}");
        }

        if (i + 1 >= values.Length || values[i + 1].StartsWith("--", StringComparison.Ordinal))
        {
            throw new ArgumentException($"Отсутствует значение {name}");
        }

        options.Add(name, values[i + 1]);
    }

    return options;
}
