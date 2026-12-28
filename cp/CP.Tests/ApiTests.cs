using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using CP.Client;
using CP.Contracts;
using NUnit.Framework;

namespace CP.Tests;

[Category("Network")]
public class ApiTests
{
    private HttpClient _http = null!;

    [SetUp]
    public void SetUp()
    {
        string? url = Environment.GetEnvironmentVariable("CP_TEST_URL");

        if (string.IsNullOrEmpty(url))
        {
            Assert.Ignore("Укажите CP_TEST_URL для проверок с отдельной тестовой базой.");
        }

        var address = new Uri(url!);
        Assert.That(address.IsLoopback && address.Scheme == "https", Is.True);
        _http = new HttpClient(StorageClient.CreateHandler(Environment.GetEnvironmentVariable("CP_TLS_SHA256")))
        {
            BaseAddress = address
        };
    }

    [TearDown]
    public void TearDown() => _http?.Dispose();

    private static Credentials CreateAccount() => new("test_" + Guid.NewGuid().ToString("N"), Guid.NewGuid().ToString());

    private async Task<AuthenticationHeaderValue> RegisterAndLogin(Credentials account)
    {
        using var created = await _http.PostAsJsonAsync("register", account);
        Assert.That(created.StatusCode, Is.EqualTo(HttpStatusCode.Created));
        using var login = await _http.PostAsJsonAsync("login", account);
        login.EnsureSuccessStatusCode();
        var session = await login.Content.ReadFromJsonAsync<Session>();

        return new AuthenticationHeaderValue("Bearer", session!.Token);
    }

    [Test]
    public async Task AuthenticationAndRevocation()
    {
        Assert.That((await _http.GetAsync("files")).StatusCode, Is.EqualTo(HttpStatusCode.Unauthorized));
        var account = CreateAccount();
        var bearer = await RegisterAndLogin(account);
        var duplicate = await _http.PostAsJsonAsync("register", account with { Login = account.Login.ToUpperInvariant() });
        Assert.That(duplicate.StatusCode, Is.EqualTo(HttpStatusCode.Conflict));
        var bad = await _http.PostAsJsonAsync("login", account with { Password = "incorrect" });
        Assert.That(bad.StatusCode, Is.EqualTo(HttpStatusCode.Unauthorized));
        _http.DefaultRequestHeaders.Authorization = bearer;
        Assert.That((await _http.PostAsync("logout", null)).StatusCode, Is.EqualTo(HttpStatusCode.NoContent));
        Assert.That((await _http.GetAsync("files")).StatusCode, Is.EqualTo(HttpStatusCode.Unauthorized));
    }

    [Test]
    public async Task IsolatedFolders()
    {
        var first = await RegisterAndLogin(CreateAccount());
        var second = await RegisterAndLogin(CreateAccount());
        const string name = "Тест + 32.bin";
        string query = "?name=" + Uri.EscapeDataString(name);
        _http.DefaultRequestHeaders.Authorization = first;

        var data = new byte[65537];
        new Random(32).NextBytes(data);
        using var put = await _http.PutAsync("files" + query, new ByteArrayContent(data));
        Assert.That(put.StatusCode, Is.EqualTo(HttpStatusCode.Created));
        var files = await _http.GetFromJsonAsync<RemoteFile[]>("files");
        Assert.That(files, Is.EqualTo(new[] { new RemoteFile("/" + name, data.Length) }));
        _http.DefaultRequestHeaders.Authorization = second;
        Assert.That(await _http.GetFromJsonAsync<RemoteFile[]>("files"), Is.Empty);
        Assert.That((await _http.GetAsync("files/content" + query)).StatusCode, Is.EqualTo(HttpStatusCode.NotFound));
        Assert.That((await _http.DeleteAsync("files" + query)).StatusCode, Is.EqualTo(HttpStatusCode.NotFound));
        using var other = await _http.PutAsync("files" + query, new ByteArrayContent([1, 2, 3]));
        Assert.That(other.StatusCode, Is.EqualTo(HttpStatusCode.Created));
        _http.DefaultRequestHeaders.Authorization = first;
        Assert.That(await _http.GetByteArrayAsync("files/content" + query), Is.EqualTo(data));
        Assert.That((await _http.DeleteAsync("files" + query)).StatusCode, Is.EqualTo(HttpStatusCode.NoContent));
        Assert.That(await _http.GetFromJsonAsync<RemoteFile[]>("files"), Is.Empty);
        _http.DefaultRequestHeaders.Authorization = second;
        Assert.That(await _http.GetByteArrayAsync("files/content" + query), Is.EqualTo(new byte[] { 1, 2, 3 }));
        await _http.DeleteAsync("files" + query);
    }

    [Test]
    public async Task ConcurrentUploads()
    {
        _http.DefaultRequestHeaders.Authorization = await RegisterAndLogin(CreateAccount());
        var attempts = Enumerable.Range(1, 6).Select(async i =>
        {
            using var response = await _http.PutAsync("files?name=same.bin", new ByteArrayContent([(byte)i]));
            return response.StatusCode;
        });

        var codes = await Task.WhenAll(attempts);
        Assert.That(codes.Count(c => c == HttpStatusCode.Created), Is.EqualTo(1));
        Assert.That(codes.Count(c => c == HttpStatusCode.Conflict), Is.EqualTo(5));
        await _http.DeleteAsync("files?name=same.bin");
    }

    [Test]
    public async Task RejectInvalidNames()
    {
        _http.DefaultRequestHeaders.Authorization = await RegisterAndLogin(CreateAccount());

        foreach (string name in new[] { "a/b", "x\\y", " ", "test.", "bad:name" })
        {
            using var result = await _http.PutAsync("files?name=" + Uri.EscapeDataString(name), new ByteArrayContent([1]));
            Assert.That(result.StatusCode, Is.EqualTo(HttpStatusCode.BadRequest));
        }
    }
}
