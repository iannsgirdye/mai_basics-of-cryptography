using System.Numerics;

namespace Lab4.Cryptography;

// Первообразные корни из единицы степени φ(n) в мультипликативной группе Z*n.
public sealed class PrimitiveRoots
{
    public int Modulus { get; }
    public int Totient { get; }
    public int? Generator { get; }
    public int Count { get; }

    private readonly int[] _orderFactors;

    public PrimitiveRoots(int modulus)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(modulus, 2);
        Modulus = modulus;
        int[] primes = PrimeDivisors(modulus);
        Totient = Phi(modulus, primes);
        _orderFactors = PrimeDivisors(Totient);

        // По теореме Гаусса допустимы 2, 4, p^k и 2p^k для нечётного простого p.
        bool oddPrimePower = modulus % 2 == 1 && primes.Length == 1;
        bool twiceOddPrimePower = modulus % 4 == 2 && primes.Length == 2;
        if (modulus is 2 or 4 || oddPrimePower || twiceOddPrimePower)
        {
            Count = Phi(Totient, _orderFactors);
            Generator = FindGenerator();
        }
    }

    public bool IsPrimitiveRoot(int candidate)
    {
        if (Count == 0 || candidate < 1 || candidate >= Modulus ||
            BigInteger.ModPow(candidate, Totient, Modulus) != 1)
        {
            return false;
        }

        foreach (int prime in _orderFactors)
        {
            if (BigInteger.ModPow(candidate, Totient / prime, Modulus) == 1)
            {
                return false;
            }
        }

        return true;
    }

    private int FindGenerator()
    {
        for (int g = 1; g < Modulus; g++)
        {
            if (IsPrimitiveRoot(g))
            {
                return g;
            }
        }

        throw new InvalidOperationException("Не найден образующий элемент циклической группы");
    }

    public IEnumerable<int> Enumerate()
    {
        if (Generator is not int g)
        {
            yield break;
        }

        if (Modulus == 2)
        {
            yield return 1;
            yield break;
        }

        // Для n > 2 порядок чётный. Перебираем лишь нечётные i, переходя от g^i к g^(i+2).
        long step = (long)g * g % Modulus;
        long power = g;
        for (long i = 1; i < Totient; i += 2)
        {
            if (CoprimeToOrder((int)i))
            {
                yield return (int)power;
            }

            power = power * step % Modulus;
        }
    }

    private bool CoprimeToOrder(int oddExponent)
    {
        // Первый простой делитель равен 2, его уже исключили выбором показателя.
        for (int j = 1; j < _orderFactors.Length; j++)
        {
            if (oddExponent % _orderFactors[j] == 0)
            {
                return false;
            }
        }

        return true;
    }

    private static int Phi(int n, int[] primes)
    {
        foreach (int p in primes)
        {
            n -= n / p;
        }

        return n;
    }

    private static int[] PrimeDivisors(int n)
    {
        var primes = new List<int>();
        for (int p = 2; p <= n / p; p = p == 2 ? 3 : p + 2)
        {
            if (n % p != 0)
            {
                continue;
            }

            primes.Add(p);
            do
            {
                n /= p;
            } while (n % p == 0);
        }

        if (n > 1)
        {
            primes.Add(n);
        }

        return primes.ToArray();
    }
}
