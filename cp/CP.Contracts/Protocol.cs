namespace CP.Contracts;

public sealed record Credentials(string Login, string Password);
public sealed record Session(string Token, DateTimeOffset ExpiresAt);
public sealed record RemoteFile(string Path, long Size);
public sealed record ApiError(string Message);

public static class Protocol
{
    public const string DefaultUrl = "https://localhost:7232";
    public const long MaxFileSize = 1024L * 1024 * 1024;
    public const long MaxUploadSize = MaxFileSize + 128;

    public static bool ValidName(string? name)
    {
        return name is { Length: > 0 and <= 180 } && name == name.Trim() && !name.EndsWith('.')
            && !name.Any(c => char.IsControl(c) || c is '/' or '\\' or ':' or '*' or '?' or '"' or '<' or '>' or '|');
    }

    public static bool ValidCredentials(Credentials credentials)
    {
        return credentials.Login is { Length: >= 3 and <= 50 }
            && credentials.Login.All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '-')
            && credentials.Password is { Length: >= 8 and <= 128 };
    }
}
