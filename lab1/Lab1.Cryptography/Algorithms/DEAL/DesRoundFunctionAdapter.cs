using System.Collections.Concurrent;
using Lab1.Cryptography.Algorithms.DES;
using Lab1.Cryptography.Interfaces;

namespace Lab1.Cryptography.Algorithms.DEAL;

public sealed class DesRoundFunctionAdapter : IRoundFunction
{

    private readonly ConcurrentDictionary<string, DesCipher> _ciphers = new();

    public byte[] Transform(byte[] block, byte[] roundKey)
    {
        ArgumentNullException.ThrowIfNull(block);
        ArgumentNullException.ThrowIfNull(roundKey);

        if (block.Length != 8 || roundKey.Length != 8)
        {
            throw new ArgumentException("Адаптер DES требует блок и ключ по 8 байт");
        }

        string encoded = Convert.ToHexString(roundKey);

        if (_ciphers.Count >= 64)
        {
            _ciphers.Clear();
        }

        var des = _ciphers.GetOrAdd(encoded, value =>
                {
                    var cipher = new DesCipher();

                    cipher.SetKey(Convert.FromHexString(value));

                    return cipher;
                });

        return des.EncryptBlock(block);
    }
}
