using System.Numerics;

namespace Lab3.Cryptography.Fields;

public sealed class GaloisFieldService
{
    // Старший коэффициент при x^8 всегда равен 1 и в байте не хранится.
    public const byte AesModulus = 0x1B;

    private static readonly bool[] Irreducible = Enumerable.Range(0, 256)
        .Select(low => CheckModulus(0x100 | low)).ToArray();

    public byte Add(byte left, byte right) => (byte)(left ^ right);

    public bool IsIrreducible(byte modulus) => Irreducible[modulus];

    public byte[] GetIrreduciblePolynomials() =>
        Enumerable.Range(0, 256).Select(i => (byte)i).Where(IsIrreducible).ToArray();

    public byte Multiply(byte left, byte right, byte modulus)
    {
        ValidateModulus(modulus);
        byte product = 0;

        while (right != 0)
        {
            if ((right & 1) != 0)
            {
                product = Add(product, left);
            }

            // Умножение на x с приведением по модулю при переносе в x^8.
            left = (byte)((left << 1) ^ ((left & 0x80) != 0 ? modulus : 0));
            right >>= 1;
        }

        return product;
    }

    public byte Inverse(byte value, byte modulus)
    {
        ValidateModulus(modulus);
        if (value == 0)
        {
            throw new DivideByZeroException("У нуля нет мультипликативного обратного элемента");
        }

        // Ненулевые элементы образуют группу порядка 255, поэтому a^(-1) = a^254.
        byte result = 1;
        for (int power = 254; power > 0; power >>= 1)
        {
            if ((power & 1) != 0)
            {
                result = Multiply(result, value, modulus);
            }

            value = Multiply(value, value, modulus);
        }

        return result;
    }

    public IReadOnlyList<BigInteger> Factorize(BigInteger polynomial) =>
        BinaryPolynomial.Factorize(polynomial);

    internal void ValidateModulus(byte modulus)
    {
        if (!IsIrreducible(modulus))
        {
            throw new ArgumentException($"Приводимый полином 0x1{modulus:X2} над GF(2)", nameof(modulus));
        }
    }

    private static bool CheckModulus(int polynomial)
    {
        // У приводимого полинома степени 8 есть делитель степени от 1 до 4.
        for (int divisor = 2; divisor < 32; divisor++)
        {
            if (BinaryPolynomial.Divide(polynomial, divisor).Remainder.IsZero)
            {
                return false;
            }
        }

        return true;
    }
}
