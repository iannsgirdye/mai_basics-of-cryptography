using System.Security.Cryptography;
using System.Text;
using CP.Contracts;
using CP.Cryptography;

namespace CP.Client;

internal static class Program
{
    private sealed class InputClosedException : Exception { }

    private static async Task<int> Main()
    {
        Console.InputEncoding = Console.OutputEncoding = new UTF8Encoding(false);
        string url = Environment.GetEnvironmentVariable("CP_URL") ?? Protocol.DefaultUrl;

        if (!Uri.TryCreate(url, UriKind.Absolute, out var endpoint) || endpoint.Scheme != Uri.UriSchemeHttps)
        {
            Console.Error.WriteLine("Укажите адрес HTTPS в CP_URL");
            return 1;
        }

        try
        {
            using var client = new StorageClient(endpoint, Environment.GetEnvironmentVariable("CP_TLS_SHA256"));
            Console.WriteLine($"Хранилище файлов  |  {endpoint}");
            await RunAsync(client);

            return 0;
        }
        catch (Exception ex) when (ex is ArgumentException or FormatException or IOException)
        {
            Console.Error.WriteLine(ex.Message);
            return 1;
        }
    }

    private static async Task RunAsync(StorageClient client)
    {
        while (true)
        {
            using var cancellation = new CancellationTokenSource();
            var token = cancellation.Token;

            void Cancel(object? sender, ConsoleCancelEventArgs args)
            {
                args.Cancel = true;
                cancellation.Cancel();
            }

            try
            {
                Console.WriteLine(client.SignedIn
                    ? "\n1 Список   2 Загрузить   3 Скачать   4 Удалить   5 Выйти из профиля   0 Выход"
                    : "\n1 Регистрация   2 Вход   0 Выход");
                string choice = Input("Выбор");

                if (choice == "0")
                {
                    break;
                }

                Console.CancelKeyPress += Cancel;

                if (!client.SignedIn && choice is "1" or "2")
                {
                    var credentials = new Credentials(Input("Логин"), Input("Пароль", secret: true));

                    if (!Protocol.ValidCredentials(credentials))
                    {
                        Console.WriteLine("Логин 3–50 знаков (A–Z, a–z, 0–9, _, -), пароль 8–128 знаков.");
                        continue;
                    }

                    await client.AuthenticateAsync(credentials, choice == "1", token);
                    Console.WriteLine(choice == "1" ? "Учётная запись создана. Выполните вход." : "Вход выполнен.");
                    continue;
                }

                switch (choice)
                {
                    case "1" when client.SignedIn:
                        await ShowFilesAsync(client, token);
                        break;
                    case "2" when client.SignedIn:
                        await UploadAsync(client, token);
                        break;
                    case "3" or "4" when client.SignedIn:
                        await SelectAsync(client, choice == "4", token);
                        break;
                    case "5" when client.SignedIn:
                        await client.LogoutAsync(token);
                        Console.WriteLine("Сеанс завершён.");
                        break;
                    default:
                        Console.WriteLine("Выберите пункт меню по номеру.");
                        break;
                }
            }
            catch (InputClosedException)
            {
                break;
            }
            catch (OperationCanceledException)
            {
                Console.WriteLine("Операция отменена или истекло время ожидания.");
            }
            catch (HttpRequestException)
            {
                Console.WriteLine("Ошибка соединения. Проверьте адрес, доступность сервера и сертификат HTTPS.");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Ошибка. {ex.Message}");
            }
            finally
            {
                Console.CancelKeyPress -= Cancel;
            }
        }

        if (client.SignedIn)
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(3));

            try { await client.LogoutAsync(timeout.Token); }
            catch (Exception) { Console.WriteLine("Сервер не подтвердил отзыв сеанса."); }
        }
    }

    private static string Input(string prompt, bool secret = false)
    {
        Console.Write(prompt + ": ");

        if (Console.IsInputRedirected || !secret)
        {
            string line = Console.ReadLine() ?? throw new InputClosedException();

            if (Console.IsInputRedirected)
            {
                Console.WriteLine(secret ? "[скрыто]" : line);
            }

            return secret ? line : line.Trim();
        }

        var value = new StringBuilder();

        while (true)
        {
            var key = Console.ReadKey(intercept: true);

            if (key.Key == ConsoleKey.Enter)
            {
                Console.WriteLine();
                return value.ToString();
            }

            if (key.Key == ConsoleKey.Backspace && value.Length > 0)
            {
                value.Length--;
            }
            else if (!char.IsControl(key.KeyChar))
            {
                value.Append(key.KeyChar);
            }
        }
    }

    private static byte[] ReadKey(CipherKind kind, int? size = null)
    {
        string lengths = size.HasValue ? (2 * size.Value).ToString() : kind == CipherKind.Rc5 ? "32" : "32, 48 или 64";
        string input = Input($"Ключ HEX ({lengths} знаков, ввод скрыт)", secret: true);

        if (input.Length % 2 != 0 || !FileCipher.ValidKeySize(kind, input.Length / 2)
            || size.HasValue && input.Length != 2 * size.Value || !input.All(char.IsAsciiHexDigit))
        {
            throw new ArgumentException("Проверьте длину ключа и символы HEX");
        }

        return Convert.FromHexString(input);
    }

    private static async Task<RemoteFile[]> ShowFilesAsync(StorageClient client, CancellationToken token)
    {
        var files = await client.ListAsync(token);

        if (files.Length == 0)
        {
            Console.WriteLine("Хранилище пусто.");
        }

        for (int i = 0; i < files.Length; i++)
        {
            Console.WriteLine($"{i + 1}) {files[i].Path}   {files[i].Size} байт");
        }

        return files;
    }

    private static async Task UploadAsync(StorageClient client, CancellationToken token)
    {
        var file = new FileInfo(Input("Путь к файлу").Trim('"'));

        if (!file.Exists || file.Length > Protocol.MaxFileSize || !Protocol.ValidName(file.Name))
        {
            throw new ArgumentException("Проверьте путь, имя (до 180 знаков) и размер файла (до 1 ГиБ)");
        }

        var kind = Input("Алгоритм (1 RC5-32/12/16, 2 Serpent)") switch
        {
            "1" => CipherKind.Rc5,
            "2" => CipherKind.Serpent,
            _ => throw new ArgumentException("Выберите 1 или 2")
        };
        string temporary = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
        var key = ReadKey(kind);

        try
        {
            Console.WriteLine("Шифрование и загрузка. Для отмены нажмите Ctrl+C.");
            await FileCipher.EncryptAsync(file.FullName, temporary, kind, key, token);
            var result = await client.UploadAsync(file.Name, temporary, token);
            Console.WriteLine($"Сохранено {result.Path}   {result.Size} байт.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            File.Delete(temporary);
        }
    }

    private static async Task SelectAsync(StorageClient client, bool delete, CancellationToken token)
    {
        var files = await ShowFilesAsync(client, token);

        if (files.Length == 0)
        {
            return;
        }

        if (!int.TryParse(Input("Номер файла"), out int number) || number < 1 || number > files.Length)
        {
            throw new ArgumentException("Нет файла с таким номером");
        }

        string name = files[number - 1].Path.TrimStart('/');

        if (delete)
        {
            if (Input($"Удалить {name} с сервера? (да/нет)").Equals("да", StringComparison.OrdinalIgnoreCase))
            {
                await client.DeleteAsync(name, token);
                Console.WriteLine("Файл удалён.");
            }

            return;
        }

        string destination = Path.GetFullPath(Input("Путь для сохранения копии").Trim('"'));

        if (File.Exists(destination) || Directory.Exists(destination))
        {
            throw new IOException("Путь занят. Выберите другое имя");
        }

        string temporary = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());

        try
        {
            await client.DownloadAsync(name, temporary, token);
            var info = await FileCipher.InspectAsync(temporary, token);
            Console.WriteLine($"Заголовок файла — {info.Algorithm}, CBC, PKCS7.");
            var key = ReadKey(info.Algorithm, info.KeyBytes);

            try
            {
                await FileCipher.DecryptAsync(temporary, destination, key, token);
                Console.WriteLine($"Проверка пройдена. Сохранено {info.OriginalLength} байт в {destination}");
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
            }
        }
        finally
        {
            File.Delete(temporary);
        }
    }
}
