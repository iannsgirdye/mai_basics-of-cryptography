using System.Globalization;
using System.Numerics;
using Lab3.Cryptography.Fields;

namespace Lab3.Demo;

internal static class FieldDemo
{
    internal static void Run(Dictionary<string, string> options)
    {
        var field = new GaloisFieldService();
        byte a = Arguments.HexByte(options.GetValueOrDefault("--a", "57"));
        byte b = Arguments.HexByte(options.GetValueOrDefault("--b", "83"));
        byte modulus = Arguments.HexByte(options.GetValueOrDefault("--modulus", "1B"));
        string hex = options.GetValueOrDefault("--polynomial", "15");

        // Нулевой старший полубайт исключает знаковое расширение BigInteger.
        if (!BigInteger.TryParse("0" + hex, NumberStyles.AllowHexSpecifier, null, out var polynomial))
        {
            throw new ArgumentException("Укажите полином шестнадцатеричными цифрами без 0x");
        }

        byte[] moduli = field.GetIrreduciblePolynomials();
        Console.WriteLine($"Неприводимые полиномы степени 8 ({moduli.Length}), младшие байты HEX");
        Console.WriteLine(string.Join(" ", moduli.Select(m => m.ToString("X2"))));
        Console.WriteLine($"Модуль 0x1{modulus:X2} — {(field.IsIrreducible(modulus) ? "неприводимый" : "приводимый")}");
        Console.WriteLine($"{a:X2} + {b:X2} = {field.Add(a, b):X2}");
        Console.WriteLine($"{a:X2} × {b:X2} = {field.Multiply(a, b, modulus):X2}");
        Console.WriteLine(a == 0 ? "У нуля нет обратного элемента" : $"{a:X2}⁻¹ = {field.Inverse(a, modulus):X2}");

        var factors = field.Factorize(polynomial);
        string product = factors.Count == 0 ? "1" : string.Join(" × ", factors.GroupBy(f => f).Select(group =>
        {
            int count = group.Count();
            string factor = $"({Format(group.Key)})";
            return count == 1 ? factor : $"{factor}^{count}";
        }));
        Console.WriteLine($"Разложение над GF(2)   {Format(polynomial)} = {product}");
    }

    private static string Format(BigInteger value)
    {
        var terms = new List<string>();
        while (!value.IsZero)
        {
            int degree = checked((int)value.GetBitLength() - 1);
            terms.Add(degree switch { 0 => "1", 1 => "x", _ => $"x^{degree}" });
            value ^= BigInteger.One << degree;
        }

        return string.Join(" + ", terms);
    }
}
