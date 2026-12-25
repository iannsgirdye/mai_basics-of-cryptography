using System.Net;
using System.Net.Sockets;
using System.Numerics;
using System.Text;
using Lab4.Cryptography;
using NUnit.Framework;

namespace Lab4.Tests;

public class ExchangeTests
{
    [Test]
    public void LectureEquations()
    {
        var alice = new DiffieHellman(3);
        var bob = new DiffieHellman(5);
        var g = DiffieHellman.Generator;
        var expected = BigInteger.Pow(g, 15) % DiffieHellman.Prime;
        Assert.That(DiffieHellman.Prime.GetBitLength(), Is.EqualTo(2048));
        Assert.That(g, Is.EqualTo(new BigInteger(11)));
        Assert.That(alice.PublicValue, Is.EqualTo(BigInteger.Pow(g, 3)));
        Assert.That(bob.PublicValue, Is.EqualTo(BigInteger.Pow(g, 5)));
        Assert.That(alice.SharedSecret(bob.PublicValue), Is.EqualTo(expected));
        Assert.That(bob.SharedSecret(alice.PublicValue), Is.EqualTo(expected));
    }

    [Test]
    public void IndependentPartiesDeriveTheSameSecret()
    {
        var alice = new DiffieHellman();
        var bob = new DiffieHellman();
        Assert.That(alice.PublicValue, Is.Not.EqualTo(bob.PublicValue));
        Assert.That(alice.SharedSecret(bob.PublicValue), Is.EqualTo(bob.SharedSecret(alice.PublicValue)));
    }

    [Test]
    public void InvalidPeerValuesAreRejected()
    {
        var alice = new DiffieHellman();
        var p = DiffieHellman.Prime;
        BigInteger[] values = [-1, 0, 1, p - 1, p, p + 1, BigInteger.Pow(DiffieHellman.Generator, 2)];
        foreach (var value in values)
        {
            Assert.Throws<ArgumentException>(() => alice.SharedSecret(value));
        }
    }

    [TestCase("", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")]
    [TestCase("abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")]
    [TestCase("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")]
    public void Sha256Vectors(string text, string expected) =>
        Assert.That(Sha256.Hash(Encoding.ASCII.GetBytes(text)), Is.EqualTo(Convert.FromHexString(expected)));

    [Test]
    public async Task ExchangeOverTcp([Values] Algorithm algorithm, [Values(0, 31, 4096)] int length)
    {
        string message = length == 31 ? "Привет, Боб!\0🌍" : new string('a', length);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var bob = new TcpClient(AddressFamily.InterNetwork);
        await bob.ConnectAsync((IPEndPoint)listener.LocalEndpoint, timeout.Token);
        using var alice = await listener.AcceptTcpClientAsync(timeout.Token);
        var receive = KeyExchange.ReceiveAsync(bob.GetStream(), token: timeout.Token);
        var send = KeyExchange.SendAsync(alice.GetStream(), algorithm, message, token: timeout.Token);
        await Task.WhenAll(send, receive);
        Assert.That(await receive, Is.EqualTo(message));
    }

    [Test]
    public void RejectsUnknownAlgorithmAndIncompleteParameters()
    {
        using var unknown = new MemoryStream([255]);
        using var partial = new MemoryStream([(byte)Algorithm.DES, 1, 2]);
        using var wrong = new MemoryStream(new byte[1 + 2 * DiffieHellman.ElementSize]);
        wrong.WriteByte((byte)Algorithm.DES);
        wrong.Position = 0;
        Assert.ThrowsAsync<InvalidDataException>(() => KeyExchange.ReceiveAsync(unknown));
        Assert.ThrowsAsync<EndOfStreamException>(() => KeyExchange.ReceiveAsync(partial));
        Assert.ThrowsAsync<InvalidDataException>(() => KeyExchange.ReceiveAsync(wrong));
    }

    [Test]
    public void EnforcesMessageLimitInBytes()
    {
        using var stream = new MemoryStream();
        Assert.ThrowsAsync<ArgumentException>(() => KeyExchange.SendAsync(stream, Algorithm.DES, new string('я', 2049)));
        Assert.That(stream.Length, Is.Zero);
    }
}
