using System.Numerics;
using Lab3.Cryptography.Fields;
using NUnit.Framework;

namespace Lab3.Tests;

public class FieldTests
{
    private readonly GaloisFieldService _field = new();

    [Test]
    public void ArithmeticExamples()
    {
        Assert.That(_field.Add(0x57, 0x83), Is.EqualTo(0xD4));
        Assert.That(_field.Multiply(0x57, 0x83, 0x1B), Is.EqualTo(0xC1));
        Assert.That(_field.Multiply(0x80, 2, 0x1D), Is.EqualTo(0x1D));
        Assert.That(_field.Inverse(0x53, 0x1B), Is.EqualTo(0xCA));
    }

    [Test]
    public void AllProductsMatchPolynomialLongDivision()
    {
        // Эталон сначала вычисляет полное произведение, затем делит его на модуль.
        byte[] moduli = _field.GetIrreduciblePolynomials();
        for (int a = 0; a < 256; a++)
        for (int b = 0; b < 256; b++)
        {
            int product = (int)MultiplyPolynomials(a, b);
            foreach (byte modulus in moduli)
            {
                int remainder = product;
                for (int bit = 14; bit >= 8; bit--)
                {
                    if ((remainder & (1 << bit)) != 0)
                    {
                        remainder ^= (0x100 | modulus) << (bit - 8);
                    }
                }

                byte actual = _field.Multiply((byte)a, (byte)b, modulus);
                if (actual != remainder)
                {
                    Assert.Fail($"{a:X2} × {b:X2} mod 1{modulus:X2}: ожидалось {remainder:X2}, получено {actual:X2}");
                }
            }
        }
    }

    [Test]
    public void EveryReducibleModulusIsRejected()
    {
        for (int i = 0; i < 256; i++)
        {
            byte modulus = (byte)i;
            if (!_field.IsIrreducible(modulus))
            {
                Assert.Throws<ArgumentException>(() => _field.Multiply(0x57, 0x83, modulus));
                Assert.Throws<ArgumentException>(() => _field.Inverse(0x53, modulus));
            }
        }
    }

    [Test]
    public void EveryNonzeroElementHasAnInverseForEveryModulus()
    {
        var moduli = _field.GetIrreduciblePolynomials();
        Assert.That(moduli, Has.Length.EqualTo(30));
        Assert.That(moduli, Is.Unique);
        foreach (byte modulus in moduli)
        {
            for (int i = 1; i <= 255; i++)
            {
                var inverse = _field.Inverse((byte)i, modulus);
                Assert.That(_field.Multiply((byte)i, inverse, modulus), Is.EqualTo(1));
            }
        }
    }

    [Test]
    public void RejectsReducibleModulusEvenForZero()
    {
        Assert.Throws<ArgumentException>(() => _field.Multiply(0, 0, 1));
        Assert.Throws<ArgumentException>(() => _field.Inverse(0, 1));
        Assert.Throws<DivideByZeroException>(() => _field.Inverse(0, 0x1B));
    }

    [Test]
    public void FactorizationAgreesWithTrialDivisionForEveryDegreeEightPolynomial()
    {
        for (int i = 0; i <= 255; i++)
        {
            var factors = _field.Factorize(0x100 | i);
            Assert.That(factors.Count == 1, Is.EqualTo(_field.IsIrreducible((byte)i)));
            Assert.That(factors.Aggregate(BigInteger.One, MultiplyPolynomials), Is.EqualTo(new BigInteger(256 + i)));
        }
    }

    [Test]
    public void FactorsAboveMachineWordWithRepeatedAndEqualDegreeFactors()
    {
        BigInteger[] expected = [2, 2, 3, 7, 11, 13, 0x11B, 0x11B, 0x11D, 0x12B, 0x12D, 0x139, 0x13F];
        var polynomial = expected.Aggregate(BigInteger.One, MultiplyPolynomials);
        Assert.That(polynomial.GetBitLength(), Is.GreaterThan(64));
        Assert.That(_field.Factorize(polynomial), Is.EqualTo(expected));
    }

    [Test]
    public void ConstantsAndInvalidPolynomials()
    {
        Assert.That(_field.Factorize(1), Is.Empty);
        Assert.Throws<ArgumentOutOfRangeException>(() => _field.Factorize(0));
        Assert.Throws<ArgumentOutOfRangeException>(() => _field.Factorize(-1));
    }

    private static BigInteger MultiplyPolynomials(BigInteger a, BigInteger b)
    {
        BigInteger result = 0;
        while (!b.IsZero)
        {
            if (!b.IsEven)
            {
                result ^= a;
            }

            a <<= 1;
            b >>= 1;
        }

        return result;
    }
}
