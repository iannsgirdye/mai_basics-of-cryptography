using System.Numerics;
using Lab1.Cryptography.Core;
using Lab1.Cryptography.Interfaces;

namespace Lab1.Cryptography.Modes;

public sealed class CtrMode(ISymmetricCipher cipher, bool decrypt, byte[] iv, CipherOptions options)
    : CounterModeBase(cipher, decrypt, options,
        new BigInteger(iv, isUnsigned: true, isBigEndian: true), BigInteger.One, cipher.BlockSize, false);
