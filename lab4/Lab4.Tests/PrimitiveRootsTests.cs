using Lab4.Cryptography;
using NUnit.Framework;

namespace Lab4.Tests;

public class PrimitiveRootsTests
{
    [TestCase(2, new[] { 1 })]
    [TestCase(4, new[] { 3 })]
    [TestCase(9, new[] { 2, 5 })]
    [TestCase(18, new[] { 5, 11 })]
    [TestCase(50, new[] { 3, 13, 17, 23, 27, 33, 37, 47 })]
    public void KnownRoots(int n, int[] expected) =>
        Assert.That(new PrimitiveRoots(n).Enumerate(), Is.EquivalentTo(expected));

    [Test]
    public void LectureExample()
    {
        var roots = new PrimitiveRoots(67);
        Assert.That(roots.Totient, Is.EqualTo(66));
        Assert.That(roots.Generator, Is.EqualTo(2));
        Assert.That(roots.Count, Is.EqualTo(20));
        Assert.That(roots.Enumerate(), Is.EqualTo(new[]
        {
            2, 32, 61, 18, 20, 13, 7, 28, 46, 50, 63, 51, 12, 48, 31, 57, 41, 11, 44, 34
        }));
    }

    [TestCase(8)]
    [TestCase(12)]
    [TestCase(15)]
    [TestCase(100000)]
    public void NonCyclicGroupsHaveNoGenerator(int n)
    {
        var roots = new PrimitiveRoots(n);
        Assert.That(roots.Generator, Is.Null);
        Assert.That(roots.Enumerate(), Is.Empty);
    }

    [TestCase(-1)]
    [TestCase(0)]
    [TestCase(1)]
    public void RejectsInvalidModuli(int n) =>
        Assert.Throws<ArgumentOutOfRangeException>(() => new PrimitiveRoots(n));

    [Test]
    public void CompareWithDirectOrderComputation()
    {
        for (int n = 2; n <= 200; n++)
        {
            var roots = new PrimitiveRoots(n);
            var expected = new List<int>();
            for (int g = 1; g < n; g++)
            {
                int power = g;
                int order = 1;
                while (power != 1 && order < n)
                {
                    power = power * g % n;
                    order++;
                }

                bool primitive = power == 1 && order == roots.Totient;
                if (primitive)
                {
                    expected.Add(g);
                }

                Assert.That(roots.IsPrimitiveRoot(g), Is.EqualTo(primitive), $"n = {n}, g = {g}");
            }

            Assert.That(roots.Enumerate(), Is.EquivalentTo(expected), $"n = {n}");
        }
    }

    [Test]
    public void FullRangeMatchesIndependentSieveWithoutDuplicates()
    {
        const int limit = 100_000;
        int[] phi = Enumerable.Range(0, limit + 1).ToArray();
        var cyclic = new bool[limit + 1];
        cyclic[2] = cyclic[4] = true;
        for (int p = 2; p <= limit; p++)
        {
            if (phi[p] != p)
            {
                continue;
            }

            for (int n = p; n <= limit; n += p)
            {
                phi[n] -= phi[n] / p;
            }

            if (p != 2)
            {
                for (long power = p; power <= limit; power *= p)
                {
                    cyclic[power] = true;
                    if (2 * power <= limit)
                    {
                        cyclic[2 * power] = true;
                    }
                }
            }
        }

        var seenAt = new int[limit + 1];
        for (int n = 2; n <= limit; n++)
        {
            var roots = new PrimitiveRoots(n);
            int expected = cyclic[n] ? phi[phi[n]] : 0;
            int actual = 0;
            foreach (int root in roots.Enumerate())
            {
                if (root < 1 || root >= n || seenAt[root] == n)
                {
                    Assert.Fail($"Недопустимый или повторный корень {root} при n = {n}");
                }

                seenAt[root] = n;
                actual++;
            }

            if (roots.Totient != phi[n] || roots.Count != expected || actual != expected)
            {
                Assert.Fail($"n = {n}, φ(n) = {phi[n]}, ожидалось {expected}, получено {actual}");
            }
        }
    }
}
