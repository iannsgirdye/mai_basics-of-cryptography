using System.Net.Http.Headers;
using System.Security.Cryptography;
using CP.Contracts;
using CP.Server;
using Npgsql;

var builder = WebApplication.CreateBuilder(args);
var connection = builder.Configuration.GetConnectionString("Storage");

if (string.IsNullOrWhiteSpace(connection))
{
    Console.Error.WriteLine("Задайте строку подключения PostgreSQL в ConnectionStrings__Storage. См. cp/README.md.");
    return 1;
}

string url = builder.Configuration["CP_URL"] ?? Protocol.DefaultUrl;

if (!Uri.TryCreate(url, UriKind.Absolute, out var endpoint) || endpoint.Scheme != Uri.UriSchemeHttps)
{
    Console.Error.WriteLine("Укажите адрес HTTPS в CP_URL");
    return 1;
}

builder.WebHost.UseUrls(url);
builder.WebHost.ConfigureKestrel(options => options.Limits.MaxRequestBodySize = Protocol.MaxUploadSize);
builder.Services.AddSingleton(_ => NpgsqlDataSource.Create(connection));
builder.Services.AddSingleton<Accounts>();
builder.Services.AddSingleton(new FileStore(Path.GetFullPath(builder.Configuration["CP_DATA"]
    ?? Path.Combine(builder.Environment.ContentRootPath, "data"))));

await using var app = builder.Build();

try
{
    await app.Services.GetRequiredService<Accounts>().InitializeAsync();
}
catch (Exception ex) when (ex is NpgsqlException or ArgumentException or TimeoutException)
{
    Console.Error.WriteLine($"Не удалось открыть PostgreSQL ({ex.GetType().Name}). Проверьте базу, строку подключения и права.");
    return 1;
}

app.Use(async (context, next) =>
{
    try
    {
        context.Response.Headers.CacheControl = "no-store";
        await next();
    }
    catch (OperationCanceledException) when (context.RequestAborted.IsCancellationRequested)
    {
        context.Abort();
    }
    catch (BadHttpRequestException ex) when (!context.Response.HasStarted)
    {
        context.Response.StatusCode = ex.StatusCode;
    }
    catch (Exception ex) when (!context.Response.HasStarted)
    {
        app.Logger.LogError("Ошибка обработки запроса {Type}", ex.GetType().Name);
        context.Response.StatusCode = 500;
        await context.Response.WriteAsJsonAsync(new ApiError("Ошибка хранилища"));
    }
});

app.MapPost("/register", async (Credentials credentials, Accounts accounts, CancellationToken token) =>
{
    if (!Protocol.ValidCredentials(credentials))
    {
        return Results.BadRequest();
    }

    return await accounts.RegisterAsync(credentials, token)
        ? Results.StatusCode(201) : Results.Conflict(new ApiError("Логин занят"));
});

app.MapPost("/login", async (Credentials credentials, Accounts accounts, CancellationToken token) =>
{
    if (!Protocol.ValidCredentials(credentials))
    {
        return Results.BadRequest();
    }

    var session = await accounts.LoginAsync(credentials, token);

    return session is null ? Results.Unauthorized() : Results.Ok(session);
});

var authorized = app.MapGroup("");
authorized.AddEndpointFilter(async (context, next) =>
{
    var http = context.HttpContext;

    if (!AuthenticationHeaderValue.TryParse(http.Request.Headers.Authorization.ToString(), out var auth)
        || !auth.Scheme.Equals("Bearer", StringComparison.OrdinalIgnoreCase)
        || auth.Parameter is not { Length: 64 } value || !value.All(char.IsAsciiHexDigit))
    {
        return Results.Unauthorized();
    }

    var hash = SHA256.HashData(Convert.FromHexString(value));
    var accounts = http.RequestServices.GetRequiredService<Accounts>();
    long? owner = await accounts.OwnerAsync(hash, http.RequestAborted);

    if (owner is null)
    {
        return Results.Unauthorized();
    }

    http.Items["owner"] = owner.Value;
    http.Items["hash"] = hash;

    return await next(context);
});

static long Owner(HttpContext http) => (long)http.Items["owner"]!;

authorized.MapPost("/logout", async (HttpContext http, Accounts accounts, CancellationToken token) =>
{
    await accounts.LogoutAsync((byte[])http.Items["hash"]!, token);

    return Results.NoContent();
});

authorized.MapGet("/files", (HttpContext http, FileStore store) => store.List(Owner(http)));

authorized.MapPut("/files", (string name, HttpContext http, FileStore store, CancellationToken token)
    => store.UploadAsync(Owner(http), name, http.Request, token));

authorized.MapGet("/files/content", (string name, HttpContext http, FileStore store)
    => store.Download(Owner(http), name));

authorized.MapDelete("/files", (string name, HttpContext http, FileStore store)
    => store.Delete(Owner(http), name));

await app.RunAsync();
return 0;
