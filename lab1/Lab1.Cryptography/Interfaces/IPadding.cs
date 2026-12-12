namespace Lab1.Cryptography.Interfaces;

public interface IPadding
{
    byte[] Pad(byte[] data, int blockSize);
    byte[] Unpad(byte[] data, int blockSize, long? originalLength = null);
}
