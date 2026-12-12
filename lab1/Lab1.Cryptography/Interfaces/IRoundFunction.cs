namespace Lab1.Cryptography.Interfaces;

public interface IRoundFunction
{
    byte[] Transform(byte[] block, byte[] roundKey);
}
