using System.Security.Cryptography;

namespace Lab1.Cryptography.Paddings;

public sealed class Iso10126Padding : PaddingBase
{
    public override byte[] Pad(byte[] data, int blockSize)
    {
        Validate(data, blockSize);

        int count = blockSize - data.Length % blockSize;
        var result = new byte[checked(data.Length + count)];

        data.CopyTo(result, 0);

        RandomNumberGenerator.Fill(result.AsSpan(data.Length, count - 1));
        result[^1] = (byte)count;

        return result;
    }

    public override byte[] Unpad(byte[] data, int blockSize, long? originalLength = null)
    {
        int count = PaddingLength(data, blockSize);

        return data[..^count];
    }
}
