namespace Lab1.Cryptography.Core;

public sealed record CipherOptions
{
    public bool Parallelize { get; init; } = true;
    public int MaxDegreeOfParallelism { get; init; } = -1;
    public int? BufferSize { get; init; }
    public bool UsePadding { get; init; } = true;
}
