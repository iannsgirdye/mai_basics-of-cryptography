using System.Globalization;
using CP.Contracts;

namespace CP.Server;

internal sealed class FileStore(string root)
{
    private const string Prefix = "f_";
    private const string Suffix = ".cp01";

    private string DirectoryFor(long owner)
        => Path.Combine(root, owner.ToString(CultureInfo.InvariantCulture));

    private string PathFor(long owner, string name)
    {
        if (!Protocol.ValidName(name))
        {
            throw new BadHttpRequestException("Некорректное имя файла");
        }

        return Path.Combine(DirectoryFor(owner), Prefix + name + Suffix);
    }

    public RemoteFile[] List(long owner)
    {
        string folder = DirectoryFor(owner);

        if (!Directory.Exists(folder))
        {
            return [];
        }

        var result = new List<RemoteFile>();

        foreach (var file in new DirectoryInfo(folder).EnumerateFiles(Prefix + "*" + Suffix))
        {
            if (file.Exists)
            {
                result.Add(new RemoteFile("/" + file.Name[Prefix.Length..^Suffix.Length], file.Length));
            }
        }

        return result.OrderBy(f => f.Path, StringComparer.Ordinal).ToArray();
    }

    public async Task<IResult> UploadAsync(long owner, string name, HttpRequest request, CancellationToken token)
    {
        string path = PathFor(owner, name);

        if (request.ContentLength is > Protocol.MaxUploadSize)
        {
            return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);
        }

        string folder = Directory.CreateDirectory(DirectoryFor(owner)).FullName;
        string temporary = Path.Combine(folder, Guid.NewGuid().ToString("N") + ".part");

        try
        {
            long size;

            await using (var output = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write,
                FileShare.None, 65536, FileOptions.Asynchronous | FileOptions.SequentialScan))
            {
                await request.Body.CopyToAsync(output, token);
                size = output.Length;
            }

            if (size == 0)
            {
                return Results.BadRequest(new ApiError("Пустой контейнер"));
            }

            token.ThrowIfCancellationRequested();

            try
            {
                File.Move(temporary, path);
            }
            catch (IOException) when (File.Exists(path))
            {
                return Results.Conflict(new ApiError("Файл с таким именем уже существует"));
            }

            return Results.Created("/files/content?name=" + Uri.EscapeDataString(name), new RemoteFile("/" + name, size));
        }
        finally
        {
            File.Delete(temporary);
        }
    }

    public IResult Download(long owner, string name)
    {
        string path = PathFor(owner, name);

        try
        {
            var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete,
                65536, FileOptions.Asynchronous | FileOptions.SequentialScan);

            return Results.Stream(stream, "application/octet-stream");
        }
        catch (IOException ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return Results.NotFound();
        }
    }

    public IResult Delete(long owner, string name)
    {
        string path = PathFor(owner, name);

        if (!File.Exists(path))
        {
            return Results.NotFound();
        }

        File.Delete(path);

        return Results.NoContent();
    }
}
