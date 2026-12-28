using Lab3.Cryptography.Fields;

namespace Lab3.Cryptography.Algorithms.Rijndael;

internal sealed class RijndaelTables
{
    internal GaloisFieldService Field { get; } = new();
    internal byte Modulus { get; }

    private readonly Lazy<byte[]> _forward;
    private readonly Lazy<byte[]> _inverse;

    internal ReadOnlySpan<byte> Forward => _forward.Value;
    internal ReadOnlySpan<byte> Inverse => _inverse.Value;

    internal RijndaelTables(byte modulus)
    {
        Field.ValidateModulus(modulus);
        Modulus = modulus;
        _forward = new Lazy<byte[]>(() => BuildBox(ForwardSubstitution));
        _inverse = new Lazy<byte[]>(() => BuildBox(InverseSubstitution));
    }

    private static byte[] BuildBox(Func<byte, byte> substitute)
    {
        var box = new byte[256];
        for (int i = 0; i < box.Length; i++)
        {
            box[i] = substitute((byte)i);
        }

        return box;
    }

    // Только при построении S-матриц ноль отображается в себя при инверсии.
    private byte Invert(byte value) => value == 0 ? (byte)0 : Field.Inverse(value, Modulus);

    private byte ForwardSubstitution(byte value)
    {
        byte x = Invert(value);
        return (byte)(x ^ byte.RotateLeft(x, 1) ^ byte.RotateLeft(x, 2)
            ^ byte.RotateLeft(x, 3) ^ byte.RotateLeft(x, 4) ^ 0x63);
    }

    private byte InverseSubstitution(byte x)
    {
        byte value = (byte)(byte.RotateLeft(x, 1) ^ byte.RotateLeft(x, 3) ^ byte.RotateLeft(x, 6) ^ 0x05);
        return Invert(value);
    }
}
