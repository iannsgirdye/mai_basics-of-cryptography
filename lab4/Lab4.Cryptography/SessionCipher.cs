using System.Numerics;
using Lab1.Cryptography.Algorithms.DES;
using Lab1.Cryptography.Core;
using Lab1.Cryptography.Enums;
using Lab1.Cryptography.Interfaces;
using Lab3.Cryptography.Algorithms.Rijndael;
using RandomNumberGenerator = System.Security.Cryptography.RandomNumberGenerator;

namespace Lab4.Cryptography;

public enum Algorithm : byte
{
    DES = 1,
    Rijndael128,
    Rijndael192,
    Rijndael256
}

internal sealed class SessionCipher
{
    private readonly Algorithm _algorithm;
    private readonly byte[] _key;
    private int BlockSize => _algorithm == Algorithm.DES ? 8 : 16;

    internal SessionCipher(Algorithm algorithm, BigInteger secret, BigInteger alice, BigInteger bob)
    {
        _algorithm = algorithm;
        int length = algorithm switch
        {
            Algorithm.DES => 8,
            Algorithm.Rijndael128 => 16,
            Algorithm.Rijndael192 => 24,
            Algorithm.Rijndael256 => 32,
            _ => throw new ArgumentOutOfRangeException(nameof(algorithm))
        };

        // Один блок функции получения ключа. Порядок A, B одинаков у обеих сторон.
        byte[] material = Sha256.Hash([0, 0, 0, 1, .. DiffieHellman.Encode(secret),
            .. "Lab4-DH-v1"u8, (byte)algorithm, .. DiffieHellman.Encode(alice), .. DiffieHellman.Encode(bob)]);
        _key = material[..length];
        if (algorithm == Algorithm.DES)
        {
            for (int i = 0; i < _key.Length; i++)
            {
                if ((System.Numerics.BitOperations.PopCount(_key[i]) & 1) == 0)
                {
                    _key[i] ^= 1;
                }
            }
        }
    }

    private CipherContext Context(byte[] iv)
    {
        ISymmetricCipher cipher = _algorithm == Algorithm.DES ? new DesCipher() : new RijndaelCipher();
        return new CipherContext(cipher, _key, EncryptionMode.CBC, PaddingMode.PKCS7, iv);
    }

    internal async Task<byte[]> EncryptAsync(byte[] data, CancellationToken token)
    {
        byte[] iv = RandomNumberGenerator.GetBytes(BlockSize);
        byte[] ciphertext = await Context(iv).EncryptAsync(data, token);
        return [.. iv, .. ciphertext];
    }

    internal Task<byte[]> DecryptAsync(byte[] packet, CancellationToken token)
    {
        if (packet.Length < 2 * BlockSize || packet.Length % BlockSize != 0)
        {
            throw new InvalidDataException("Некорректная длина зашифрованного сообщения");
        }

        return Context(packet[..BlockSize]).DecryptAsync(packet[BlockSize..], token);
    }
}
