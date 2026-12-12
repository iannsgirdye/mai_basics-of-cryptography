using Lab1.Cryptography.Core;
using Lab1.Cryptography.Enums;
using Lab1.Cryptography.Interfaces;

namespace Lab1.Cryptography.Modes;

internal static class ModeFactory
{
    internal static IEncryptionMode Create(EncryptionMode mode, ISymmetricCipher cipher,
        bool decrypt, byte[]? iv, CipherOptions options) => mode switch
        {
            EncryptionMode.ECB => new EcbMode(cipher, decrypt, options),
            EncryptionMode.CBC => new CbcMode(cipher, decrypt, iv!, options),
            EncryptionMode.PCBC => new PcbcMode(cipher, decrypt, iv!, options),
            EncryptionMode.CFB => new CfbMode(cipher, decrypt, iv!, options),
            EncryptionMode.OFB => new OfbMode(cipher, decrypt, iv!, options),
            EncryptionMode.CTR => new CtrMode(cipher, decrypt, iv!, options),
            EncryptionMode.RandomDelta => new RandomDeltaMode(cipher, decrypt, iv!, options),
            _ => throw new ArgumentOutOfRangeException(nameof(mode))
        };
}
