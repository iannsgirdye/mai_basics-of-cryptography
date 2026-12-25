using System.Text;
using Lab3.Demo;

Console.OutputEncoding = Encoding.UTF8;

try
{
    if (args.Contains("--help") || args.Contains("-h"))
    {
        Console.WriteLine("""
            --field [--a HEX] [--b HEX] [--modulus HEX] [--polynomial HEX]
                Операции в GF(2^8), список модулей и разложение двоичного полинома
                По умолчанию a = 57, b = 83, модуль = 1B, полином = 15

            --file путь [параметры]
                Шифрование, расшифрование и побайтовое сравнение одного файла
                --block-size 128|192|256      Размер блока в битах (128)
                --key-size 128|192|256        Размер ключа в битах (по ключу или 128)
                --modulus HEX                 Младший байт полинома (1B для AES)
                --mode ECB|CBC|PCBC|CFB|OFB|CTR|RandomDelta (ECB)
                --padding Zeros|ANSI_X923|PKCS7|ISO10126 (PKCS7)
                --key HEX                     Ключ из 16, 24 или 32 байт
                --iv HEX                      Вектор длиной в блок, кроме ECB
                --buffer-size N               Буфер в байтах (65536)
                --sequential                  Отключить параллельную обработку
                --output папка                Сохранить оба файла в новой подпапке

            --demo [--file путь]... [--output папка]
                Общая демонстрация на массивах и файлах. Запускается также без аргументов.
                Дополнительные файлы обрабатываются 252 раза каждый.

            Значения HEX указываются без 0x. Пропущенные ключ и IV генерируются.
            Для RandomDelta последний байт IV должен быть нечётным.
            Программа учебная. Ключи видны в консоли или в manifest.json.
            """);
        return;
    }

    if (args.Length == 0 || args[0] == "--demo")
    {
        FieldDemo.Run([]);
        await FileDemo.RunAllAsync(args.Skip(1).ToArray());
    }
    else if (args[0] == "--field")
    {
        FieldDemo.Run(Arguments.Parse(args[1..], "--a", "--b", "--modulus", "--polynomial"));
    }
    else
    {
        await FileDemo.RunSingleAsync(Arguments.Parse(args, "--file", "--block-size", "--key-size",
            "--modulus", "--mode", "--padding", "--key", "--iv", "--buffer-size", "--sequential", "--output"));
    }
}
catch (Exception exception)
{
    Console.Error.WriteLine(exception.Message);
    Environment.ExitCode = 1;
}
