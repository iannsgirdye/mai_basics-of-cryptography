namespace Lab1.Cryptography.Paddings;

public sealed class ZerosPadding : PaddingBase
{
    public override byte[] Pad(byte[] data, int blockSize)
    {
        Validate(data, blockSize);

        int count = (blockSize - data.Length % blockSize) % blockSize;
        var result = new byte[checked(data.Length + count)];

        data.CopyTo(result, 0);

        return result;
    }

    public override byte[] Unpad(byte[] data, int blockSize, long? originalLength = null)
    {
        Validate(data, blockSize, true);

        if (originalLength is null)
        {
            throw new ArgumentException("Zeros требует исходную длину сообщения", nameof(originalLength));
        }

        long length = originalLength.Value;

        if (length < 0 || length > data.Length || data.Length - length >= blockSize)
        {
            throw new InvalidDataException("Исходная длина не согласуется с размером Zeros");
        }

        for (long i = length; i < data.Length; i++)
        {
            if (data[i] != 0)
            {
                throw new InvalidDataException("Ненулевой байт набивки Zeros");
            }
        }

        return data[..(int)length];
    }
}
