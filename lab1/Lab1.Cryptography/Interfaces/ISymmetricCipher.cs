namespace Lab1.Cryptography.Interfaces;

public interface ISymmetricCipher
{
    int BlockSize
    {
        get;
    }
    void SetKey(byte[] key);
    byte[] EncryptBlock(byte[] block);
    byte[] DecryptBlock(byte[] block);
}
