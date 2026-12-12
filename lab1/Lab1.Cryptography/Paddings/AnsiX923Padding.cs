namespace Lab1.Cryptography.Paddings;

public sealed class AnsiX923Padding : PaddingBase
{
    public override byte[] Pad(byte[] data, int blockSize)
    {
        Validate(data, blockSize);

        int count = blockSize - data.Length % blockSize;
        var result = new byte[checked(data.Length + count)];

        data.CopyTo(result, 0);
        result[^1] = (byte)count;

        return result;
    }

    public override byte[] Unpad(byte[] data, int blockSize, long? originalLength = null)
    {
        int count = PaddingLength(data, blockSize);

        for (int i = data.Length - count; i < data.Length - 1; i++)
        {
            if (data[i] != 0)
            {
                throw new InvalidDataException("Повреждена набивка ANSI X.923");
            }
        }

        return data[..^count];
    }
}
