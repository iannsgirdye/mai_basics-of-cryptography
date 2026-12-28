using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Net.Security;
using System.Security.Cryptography;
using CP.Contracts;

namespace CP.Client;

internal sealed class StorageClient : IDisposable
{
    private readonly HttpClient _http;

    public StorageClient(Uri address, string? pinnedHash)
    {
        _http = new HttpClient(CreateHandler(pinnedHash)) { BaseAddress = address, Timeout = TimeSpan.FromMinutes(10) };
    }

    internal static HttpClientHandler CreateHandler(string? pinnedHash)
    {
        var handler = new HttpClientHandler { AllowAutoRedirect = false };

        if (!string.IsNullOrWhiteSpace(pinnedHash))
        {
            var expected = Convert.FromHexString(pinnedHash);

            if (expected.Length != 32)
            {
                throw new ArgumentException("CP_TLS_SHA256 должен содержать 64 шестнадцатеричных символа");
            }

            handler.ServerCertificateCustomValidationCallback = (_, cert, _, errors) =>
                cert is not null && (errors & ~SslPolicyErrors.RemoteCertificateChainErrors) == 0
                && cert.NotBefore <= DateTime.Now && DateTime.Now <= cert.NotAfter
                && CryptographicOperations.FixedTimeEquals(cert.GetCertHash(HashAlgorithmName.SHA256), expected);
        }

        return handler;
    }

    public bool SignedIn => _http.DefaultRequestHeaders.Authorization is not null;

    private void Check(HttpResponseMessage response)
    {
        if (response.IsSuccessStatusCode)
        {
            return;
        }

        if (response.StatusCode == HttpStatusCode.Unauthorized && SignedIn)
        {
            _http.DefaultRequestHeaders.Authorization = null;
            throw new InvalidOperationException("Сеанс завершён. Войдите повторно");
        }

        throw new InvalidOperationException((int)response.StatusCode switch
        {
            400 => "Проверьте введённые данные",
            401 => "Неверный логин или пароль",
            404 => "Файл не найден",
            409 => SignedIn ? "Файл с таким именем уже есть" : "Логин занят",
            413 => "Превышен допустимый размер файла",
            _ => $"Ошибка сервера, код {(int)response.StatusCode}"
        });
    }

    private static async Task<T> ReadAsync<T>(HttpResponseMessage response, CancellationToken token)
        => await response.Content.ReadFromJsonAsync<T>(token) ?? throw new InvalidDataException("Пустой ответ сервера");

    public async Task AuthenticateAsync(Credentials credentials, bool register, CancellationToken token)
    {
        using var response = await _http.PostAsJsonAsync(register ? "register" : "login", credentials, token);
        Check(response);

        if (!register)
        {
            var session = await ReadAsync<Session>(response, token);
            _http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", session.Token);
        }
    }

    public async Task LogoutAsync(CancellationToken token)
    {
        try
        {
            using var response = await _http.PostAsync("logout", null, token);
            Check(response);
        }
        finally
        {
            _http.DefaultRequestHeaders.Authorization = null;
        }
    }

    public async Task<RemoteFile[]> ListAsync(CancellationToken token)
    {
        using var response = await _http.GetAsync("files", token);
        Check(response);

        return await ReadAsync<RemoteFile[]>(response, token);
    }

    public async Task<RemoteFile> UploadAsync(string name, string path, CancellationToken token)
    {
        await using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 65536, true);
        using var content = new StreamContent(file);
        content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        using var response = await _http.PutAsync("files?name=" + Uri.EscapeDataString(name), content, token);
        Check(response);

        return await ReadAsync<RemoteFile>(response, token);
    }

    public async Task DownloadAsync(string name, string path, CancellationToken token)
    {
        using var response = await _http.GetAsync("files/content?name=" + Uri.EscapeDataString(name),
            HttpCompletionOption.ResponseHeadersRead, token);
        Check(response);

        if (response.Content.Headers.ContentLength is not (>= 1 and <= Protocol.MaxUploadSize))
        {
            throw new InvalidDataException("Недопустимый размер контейнера");
        }

        await using var file = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None, 65536, true);
        await response.Content.CopyToAsync(file, token);
    }

    public async Task DeleteAsync(string name, CancellationToken token)
    {
        using var response = await _http.DeleteAsync("files?name=" + Uri.EscapeDataString(name), token);
        Check(response);
    }

    public void Dispose() => _http.Dispose();
}
