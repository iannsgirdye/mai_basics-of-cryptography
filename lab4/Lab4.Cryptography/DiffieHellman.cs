using System.Numerics;
using System.Security.Cryptography;

namespace Lab4.Cryptography;

public sealed class DiffieHellman
{
    // Только простое p из RFC 3526, раздел 3. Первообразный корень выбираем сами.
    private const string PrimeHex =
        "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1" +
        "29024E088A67CC74020BBEA63B139B22514A08798E3404DD" +
        "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245" +
        "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
        "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D" +
        "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F" +
        "83655D23DCA3AD961C62F356208552BB9ED529077096966D" +
        "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B" +
        "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9" +
        "DE2BCBF6955817183995497CEA956AE515D2261898FA0510" +
        "15728E5A8AACAA68FFFFFFFFFFFFFFFF";

    public const int ElementSize = 256;
    public static BigInteger Prime { get; } = new(Convert.FromHexString(PrimeHex), true, true);
    private static readonly BigInteger Q = (Prime - 1) / 2;
    public static BigInteger Generator { get; } = FindGenerator();

    private readonly BigInteger _secret;
    public BigInteger PublicValue { get; }

    public DiffieHellman() : this(NewExponent()) { }

    internal DiffieHellman(BigInteger exponent)
    {
        if (exponent <= 1 || exponent >= Q || exponent.IsEven)
        {
            throw new ArgumentOutOfRangeException(nameof(exponent));
        }

        _secret = exponent;
        PublicValue = BigInteger.ModPow(Generator, _secret, Prime);
    }

    private static BigInteger NewExponent()
    {
        // Нечётный 320-битный показатель взаимно прост с 2q.
        byte[] bytes = RandomNumberGenerator.GetBytes(40);
        bytes[0] |= 0x80;
        bytes[^1] |= 1;
        return new BigInteger(bytes, isUnsigned: true, isBigEndian: true);
    }

    private static BigInteger FindGenerator()
    {
        // У p-1 = 2q только два простых делителя. Проверяем порядок, как в задании 1.
        for (int g = 2; ; g++)
        {
            if (HasFullOrder(g))
            {
                return g;
            }
        }
    }

    private static bool HasFullOrder(BigInteger value) =>
        value > 1 && value < Prime - 1 &&
        BigInteger.ModPow(value, 2, Prime) != 1 &&
        BigInteger.ModPow(value, Q, Prime) == Prime - 1;

    public BigInteger SharedSecret(BigInteger peerValue)
    {
        if (!HasFullOrder(peerValue))
        {
            throw new ArgumentException("Недопустимое открытое значение участника", nameof(peerValue));
        }

        return BigInteger.ModPow(peerValue, _secret, Prime);
    }

    internal static byte[] Encode(BigInteger value)
    {
        var result = new byte[ElementSize];
        int size = value.GetByteCount(isUnsigned: true);
        value.TryWriteBytes(result.AsSpan(ElementSize - size), out _, isUnsigned: true, isBigEndian: true);
        return result;
    }
}
