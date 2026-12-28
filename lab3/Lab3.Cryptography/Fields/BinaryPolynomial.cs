using System.Numerics;

namespace Lab3.Cryptography.Fields;

// Бит i хранит коэффициент при x^i. Все операции выполняются над GF(2).
internal static class BinaryPolynomial
{
    private const int X = 0b10;

    private static int Degree(BigInteger value) => checked((int)(value.GetBitLength() - 1));

    internal static (BigInteger Quotient, BigInteger Remainder) Divide(BigInteger value, BigInteger divisor)
    {
        int degree = Degree(divisor);
        BigInteger quotient = 0;

        for (int shift = Degree(value) - degree; shift >= 0; shift = Degree(value) - degree)
        {
            quotient |= BigInteger.One << shift;
            value ^= divisor << shift;
        }

        return (quotient, value);
    }

    private static BigInteger Gcd(BigInteger a, BigInteger b)
    {
        while (!b.IsZero)
        {
            (a, b) = (b, Divide(a, b).Remainder);
        }

        return a;
    }

    private static BigInteger SquareMod(BigInteger value, BigInteger modulus)
    {
        // В характеристике 2 при возведении в квадрат степени удваиваются.
        BigInteger square = 0;
        while (!value.IsZero)
        {
            int degree = Degree(value);
            square |= BigInteger.One << (2 * degree);
            value ^= BigInteger.One << degree;
        }

        return Divide(square, modulus).Remainder;
    }

    internal static IReadOnlyList<BigInteger> Factorize(BigInteger polynomial)
    {
        if (polynomial.Sign <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(polynomial), "Ожидается ненулевой двоичный полином");
        }

        var factors = new List<BigInteger>();
        BigInteger power = X;

        // x^(2^d) + x содержит по одному разу все неприводимые полиномы,
        // степени которых делят d. Меньшие степени уже удалены.
        for (int d = 1; d <= Degree(polynomial) / 2; d++)
        {
            power = SquareMod(power, polynomial);
            BigInteger group = Gcd(polynomial, power ^ X);

            if (group.IsOne)
            {
                continue;
            }

            foreach (var factor in SplitEqualDegree(group, d))
            {
                while (true)
                {
                    var (quotient, remainder) = Divide(polynomial, factor);
                    if (!remainder.IsZero)
                    {
                        break;
                    }

                    factors.Add(factor);
                    polynomial = quotient;
                }
            }
        }

        if (!polynomial.IsOne)
        {
            factors.Add(polynomial);
        }

        factors.Sort();
        return factors;
    }

    private static IEnumerable<BigInteger> SplitEqualDegree(BigInteger group, int degree)
    {
        if (Degree(group) == degree)
        {
            yield return group;
            yield break;
        }

        // След a + a² + ... + a^(2^(d-1)) равен 0 или 1 по каждому множителю.
        // Перебираем базис 1, x, x², ... (константа не разделяет множители).
        for (int i = 1; i < Degree(group); i++)
        {
            BigInteger basis = BigInteger.One << i;
            BigInteger trace = basis;
            for (int j = 1; j < degree; j++)
            {
                trace = SquareMod(trace, group) ^ basis;
            }

            BigInteger part = Gcd(group, trace);
            if (part.IsOne || part == group)
            {
                continue;
            }

            foreach (var factor in SplitEqualDegree(part, degree))
            {
                yield return factor;
            }

            foreach (var factor in SplitEqualDegree(Divide(group, part).Quotient, degree))
            {
                yield return factor;
            }

            yield break;
        }

        throw new InvalidOperationException("Не удалось разделить множители одинаковой степени");
    }
}
