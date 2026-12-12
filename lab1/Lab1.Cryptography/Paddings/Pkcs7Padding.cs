namespace Lab1.Cryptography.Paddings;

public sealed class Pkcs7Padding : PaddingBase
{
    public override byte[] Pad(byte[] data, int blockSize)
    {
        Validate(data, blockSize);

        int count = blockSize - data.Length % blockSize;
        var result = new byte[checked(data.Length + count)];

        data.CopyTo(result, 0);
        result.AsSpan(data.Length).Fill((byte)count);

        return result;
    }

    public override byte[] Unpad(byte[] data, int blockSize, long? originalLength = null)
    {
        int count = PaddingLength(data, blockSize);

        for (int i = data.Length - count; i < data.Length; i++)
        {
            if (data[i] != count)
            {
                throw new InvalidDataException("Повреждена набивка PKCS7");
            }
        }

        return data[..^count];
    }
}
