namespace Lab1.Cryptography.Interfaces;

public interface IRoundKeyGenerator
{
    byte[][] GenerateRoundKeys(byte[] key);
}
