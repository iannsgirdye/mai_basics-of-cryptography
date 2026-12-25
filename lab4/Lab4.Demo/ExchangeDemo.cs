using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Lab4.Cryptography;

namespace Lab4.Demo;

internal static class ExchangeDemo
{
    internal static async Task AliceAsync(Algorithm algorithm, string message, int port, bool automatic,
        CancellationToken token)
    {
        if (Encoding.UTF8.GetByteCount(message) > KeyExchange.MaxMessageBytes)
        {
            throw new ArgumentException($"Сообщение превышает {KeyExchange.MaxMessageBytes} байт UTF-8");
        }

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        timeout.CancelAfter(TimeSpan.FromSeconds(60));
        using var listener = new TcpListener(IPAddress.Loopback, port);
        listener.Start(1);
        port = ((IPEndPoint)listener.LocalEndpoint).Port;
        Console.WriteLine($"Алиса (PID {Environment.ProcessId}) ожидает Боба на 127.0.0.1:{port}");
        using var child = automatic ? StartBob(port) : null;
        try
        {
            using var client = await listener.AcceptTcpClientAsync(timeout.Token);
            listener.Stop();
            await KeyExchange.SendAsync(client.GetStream(), algorithm, message,
                line => Console.WriteLine($"Алиса | {line}"), timeout.Token);

            if (child != null)
            {
                await child.WaitForExitAsync(timeout.Token);
                if (child.ExitCode != 0)
                {
                    throw new InvalidOperationException("Процесс Боба завершился с ошибкой");
                }
            }

            Console.WriteLine($"Алиса | {algorithm} — подтверждение проверено. Обмен выполнен.");
        }
        finally
        {
            if (child is { HasExited: false })
            {
                child.Kill();
                await child.WaitForExitAsync();
            }
        }
    }

    internal static async Task BobAsync(int port, CancellationToken token)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        timeout.CancelAfter(TimeSpan.FromSeconds(60));
        using var client = new TcpClient(AddressFamily.InterNetwork);
        Console.WriteLine($"Боб (PID {Environment.ProcessId}) подключается к 127.0.0.1:{port}");
        await client.ConnectAsync(IPAddress.Loopback, port, timeout.Token);
        string message = await KeyExchange.ReceiveAsync(client.GetStream(),
            line => Console.WriteLine($"Боб   | {line}"), timeout.Token);
        Console.WriteLine($"Боб   | Расшифровано «{message}». Подтверждение отправлено.");
    }

    private static Process StartBob(int port)
    {
        string executable = Environment.ProcessPath ?? throw new InvalidOperationException("Не найден путь приложения");
        var start = new ProcessStartInfo(executable) { UseShellExecute = false };
        if (Path.GetFileNameWithoutExtension(executable).Equals("dotnet", StringComparison.OrdinalIgnoreCase))
        {
            start.ArgumentList.Add(typeof(ExchangeDemo).Assembly.Location);
        }

        start.ArgumentList.Add("--bob");
        start.ArgumentList.Add("--port");
        start.ArgumentList.Add(port.ToString());
        return Process.Start(start) ?? throw new InvalidOperationException("Не удалось запустить процесс Боба");
    }
}
