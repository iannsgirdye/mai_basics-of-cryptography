using Lab1.Cryptography.Interfaces;

namespace Lab1.Cryptography.Paddings;

public abstract class PaddingBase : IPadding
{
    public abstract byte[] Pad(byte[] data, int blockSize);

    public abstract byte[] Unpad(byte[] data, int blockSize, long? originalLength = null);

    protected static void Validate(byte[] data, int blockSize, bool aligned = false)
    {
        ArgumentNullException.ThrowIfNull(data);

        if (blockSize is < 1 or > 255)
        {
            throw new ArgumentOutOfRangeException(nameof(blockSize));
        }

        if (aligned && data.Length % blockSize != 0)
        {
            throw new InvalidDataException("Некратный размер набитых данных");
        }
    }

    protected static int PaddingLength(byte[] data, int blockSize)
    {
        Validate(data, blockSize, true);

        if (data.Length == 0)
        {
            throw new InvalidDataException("Нет блока набивки");
        }

        int count = data[^1];

        if (count < 1 || count > blockSize || count > data.Length)
        {
            throw new InvalidDataException("Неверная длина набивки");
        }

        return count;
    }
}
