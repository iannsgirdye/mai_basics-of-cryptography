using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;

namespace Lab4.Cryptography;

// Один обмен на соединение. За установку соединения отвечает консольное приложение.
public static class KeyExchange
{
    public const int MaxMessageBytes = 4096;
    private const int NonceSize = 32;
    private const int MaxPacketSize = MaxMessageBytes + NonceSize + 16 + 16;
    private static readonly UTF8Encoding Utf8 = new(false, true);

    public static async Task SendAsync(Stream stream, Algorithm algorithm, string message,
        Action<string>? log = null, CancellationToken token = default)
    {
        if (!Enum.IsDefined(algorithm))
        {
            throw new ArgumentOutOfRangeException(nameof(algorithm));
        }

        byte[] text = Utf8.GetBytes(message);
        if (text.Length > MaxMessageBytes)
        {
            throw new ArgumentException($"Допустимо до {MaxMessageBytes} байт UTF-8", nameof(message));
        }

        var alice = new DiffieHellman();
        log?.Invoke($"p — {DiffieHellman.Prime.GetBitLength()} бит, g = {DiffieHellman.Generator}, {algorithm}");
        log?.Invoke($"A = {Preview(alice.PublicValue)}");
        await stream.WriteAsync(new byte[] { (byte)algorithm }, token);
        await WriteElementAsync(stream, DiffieHellman.Prime, token);
        await WriteElementAsync(stream, DiffieHellman.Generator, token);
        await WriteElementAsync(stream, alice.PublicValue, token);

        BigInteger b = await ReadElementAsync(stream, token);
        var cipher = new SessionCipher(algorithm, alice.SharedSecret(b), alice.PublicValue, b);
        log?.Invoke($"Получено B = {Preview(b)}. Ключ вычислен локально.");

        byte[] payload = [.. RandomNumberGenerator.GetBytes(NonceSize), .. text];
        byte[] packet = await cipher.EncryptAsync(payload, token);
        await WritePacketAsync(stream, packet, token);
        log?.Invoke($"Передано {packet.Length} байт с IV. Ожидание подтверждения.");

        byte[] reply = await cipher.DecryptAsync(await ReadPacketAsync(stream, token), token);
        if (!CryptographicOperations.FixedTimeEquals(reply, Sha256.Hash(payload)))
        {
            throw new InvalidDataException("Подтверждение Боба не совпало");
        }
    }

    public static async Task<string> ReceiveAsync(Stream stream, Action<string>? log = null,
        CancellationToken token = default)
    {
        var header = new byte[1];
        await stream.ReadExactlyAsync(header, token);
        var algorithm = (Algorithm)header[0];
        if (!Enum.IsDefined(algorithm))
        {
            throw new InvalidDataException("Неизвестный алгоритм");
        }

        BigInteger prime = await ReadElementAsync(stream, token);
        BigInteger generator = await ReadElementAsync(stream, token);
        if (prime != DiffieHellman.Prime || generator != DiffieHellman.Generator)
        {
            throw new InvalidDataException("Неизвестные параметры группы");
        }

        BigInteger a = await ReadElementAsync(stream, token);
        var bob = new DiffieHellman();
        var cipher = new SessionCipher(algorithm, bob.SharedSecret(a), a, bob.PublicValue);
        log?.Invoke($"Получено A = {Preview(a)}, {algorithm}. Ключ вычислен локально.");
        await WriteElementAsync(stream, bob.PublicValue, token);
        log?.Invoke($"B = {Preview(bob.PublicValue)}");

        byte[] payload = await cipher.DecryptAsync(await ReadPacketAsync(stream, token), token);
        if (payload.Length < NonceSize || payload.Length > MaxMessageBytes + NonceSize)
        {
            throw new InvalidDataException("Неверная длина расшифрованного сообщения");
        }

        string message = Utf8.GetString(payload, NonceSize, payload.Length - NonceSize);
        byte[] reply = await cipher.EncryptAsync(Sha256.Hash(payload), token);
        await WritePacketAsync(stream, reply, token);
        return message;
    }

    private static string Preview(BigInteger value) =>
        Convert.ToHexString(DiffieHellman.Encode(value).AsSpan(0, 12)) + "…";

    private static ValueTask WriteElementAsync(Stream stream, BigInteger value, CancellationToken token) =>
        stream.WriteAsync(DiffieHellman.Encode(value), token);

    private static async Task<BigInteger> ReadElementAsync(Stream stream, CancellationToken token)
    {
        var bytes = new byte[DiffieHellman.ElementSize];
        await stream.ReadExactlyAsync(bytes, token);
        return new BigInteger(bytes, isUnsigned: true, isBigEndian: true);
    }

    private static async Task WritePacketAsync(Stream stream, byte[] data, CancellationToken token)
    {
        var size = new byte[4];
        BinaryPrimitives.WriteInt32BigEndian(size, data.Length);
        await stream.WriteAsync(size, token);
        await stream.WriteAsync(data, token);
    }

    private static async Task<byte[]> ReadPacketAsync(Stream stream, CancellationToken token)
    {
        var size = new byte[4];
        await stream.ReadExactlyAsync(size, token);
        int length = BinaryPrimitives.ReadInt32BigEndian(size);
        if (length is < 1 or > MaxPacketSize)
        {
            throw new InvalidDataException("Недопустимая длина пакета");
        }

        var data = new byte[length];
        await stream.ReadExactlyAsync(data, token);
        return data;
    }
}
