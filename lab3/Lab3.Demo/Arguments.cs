using System.Globalization;

namespace Lab3.Demo;

internal static class Arguments
{
    internal static Dictionary<string, string> Parse(string[] args, params string[] allowed)
    {
        var options = new Dictionary<string, string>();
        for (int i = 0; i < args.Length; i++)
        {
            string name = args[i];
            if (!allowed.Contains(name) || options.ContainsKey(name))
            {
                throw new ArgumentException($"Неизвестный или повторный параметр {name}. См. --help");
            }

            options[name] = name == "--sequential" ? "true" : ReadValue(args, ref i);
        }

        return options;
    }

    internal static string ReadValue(string[] args, ref int index)
    {
        string name = args[index++];
        if (index == args.Length || string.IsNullOrWhiteSpace(args[index]) || args[index].StartsWith("--"))
        {
            throw new ArgumentException($"Не задано значение {name}");
        }

        return args[index];
    }

    internal static byte HexByte(string text)
    {
        if (text.Length != 2 || !byte.TryParse(text, NumberStyles.AllowHexSpecifier, null, out byte value))
        {
            throw new ArgumentException($"Для байта нужны две шестнадцатеричные цифры. Получено «{text}»");
        }

        return value;
    }

    internal static int SizeInBytes(string bits) => bits switch
    {
        "128" => 16,
        "192" => 24,
        "256" => 32,
        _ => throw new ArgumentException("Допустимые длины блока и ключа в битах — 128, 192, 256")
    };

    internal static T EnumValue<T>(string text) where T : struct, Enum
    {
        if (!Enum.GetNames<T>().Contains(text, StringComparer.OrdinalIgnoreCase))
        {
            throw new ArgumentException($"Выберите одно из значений {string.Join(", ", Enum.GetNames<T>())}");
        }

        return Enum.Parse<T>(text, true);
    }
}
