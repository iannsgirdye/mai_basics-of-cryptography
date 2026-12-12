namespace Lab1.Cryptography.Interfaces;

public interface IEncryptionMode
{
    byte[] Transform(byte[] data, CancellationToken cancellationToken = default);
}
