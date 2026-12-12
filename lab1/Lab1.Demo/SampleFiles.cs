using System.Text;

namespace Lab1.Demo;

internal static class SampleFiles
{
    internal static async Task<string[]> CreateAsync(string directory)
    {
        Directory.CreateDirectory(directory);

        await File.WriteAllBytesAsync(Path.Combine(directory, "empty.bin"), []);
        await File.WriteAllBytesAsync(Path.Combine(directory, "ascii-zero.txt"), [(byte)'0']);
        await File.WriteAllBytesAsync(Path.Combine(directory, "null-byte.bin"), [0x00]);
        await File.WriteAllTextAsync(Path.Combine(directory, "text.txt"), "Лабораторная №1: DES и DEAL. Проверка UTF-8 и нулевого байта.\0", Encoding.UTF8);

        byte[] bitmap = MakeBitmap();

        await File.WriteAllBytesAsync(Path.Combine(directory, "image.bmp"), bitmap);
        await File.WriteAllBytesAsync(Path.Combine(directory, "sound.wav"), MakeWave());
        await File.WriteAllBytesAsync(Path.Combine(directory, "video.avi"), MakeVideo(bitmap[54..]));

        string tests = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "../../../../Lab1.Tests/AlgorithmTests.cs"));

        if (File.Exists(tests))
        {
            File.Copy(tests, Path.Combine(directory, "AlgorithmTests.cs"));
        }
        else
        {
            await File.WriteAllTextAsync(Path.Combine(directory, "example.cs"), "byte[] data = [1, 2, 0];\n");
        }

        return Directory.GetFiles(directory);
    }

    private static byte[] MakeBitmap()
    {
        const int width = 16, height = 16, stride = 48;
        using var stream = new MemoryStream();
        using var writer = new BinaryWriter(stream);

        writer.Write((byte)'B');
        writer.Write((byte)'M');
        writer.Write(54 + stride * height);
        writer.Write(0);
        writer.Write(54);

        writer.Write(40);
        writer.Write(width);
        writer.Write(height);
        writer.Write((short)1);
        writer.Write((short)24);
        writer.Write(0);
        writer.Write(stride * height);
        writer.Write(2835);
        writer.Write(2835);
        writer.Write(0);
        writer.Write(0);

        for (int y = 0; y < height; y++)
        {
            for (int x = 0; x < width; x++)
            {
                writer.Write((byte)(x * 16));
                writer.Write((byte)(y * 16));
                writer.Write((byte)128);
            }
        }

        return stream.ToArray();
    }

    private static byte[] MakeWave()
    {
        const int samples = 800, rate = 8000;
        using var stream = new MemoryStream();
        using var writer = new BinaryWriter(stream);

        FourCC(writer, "RIFF");
        writer.Write(36 + samples * 2);
        FourCC(writer, "WAVE");

        FourCC(writer, "fmt ");
        writer.Write(16);
        writer.Write((short)1);
        writer.Write((short)1);
        writer.Write(rate);
        writer.Write(rate * 2);
        writer.Write((short)2);
        writer.Write((short)16);

        FourCC(writer, "data");
        writer.Write(samples * 2);

        for (int i = 0; i < samples; i++)
        {
            writer.Write((short)(8000 * Math.Sin(2 * Math.PI * 440 * i / rate)));
        }

        return stream.ToArray();
    }

    private static byte[] MakeVideo(byte[] frame)
    {
        byte[] header = List("hdrl",
            Chunk("avih", Bytes(w =>
            {
                foreach (int value in new[] { 500000, 1536, 0, 0, 2, 0, 1, 768, 16, 16, 0, 0, 0, 0 })
                {
                    w.Write(value);
                }
            })),
            List("strl", Chunk("strh", Bytes(w =>
            {
                FourCC(w, "vids");
                FourCC(w, "DIB ");
                w.Write(0);
                w.Write((short)0);
                w.Write((short)0);

                foreach (int value in new[] { 0, 1, 2, 0, 2, 768, -1, 0 })
                {
                    w.Write(value);
                }

                w.Write((short)0);
                w.Write((short)0);
                w.Write((short)16);
                w.Write((short)16);
            })), Chunk("strf", Bytes(w =>
            {
                w.Write(40);
                w.Write(16);
                w.Write(16);
                w.Write((short)1);
                w.Write((short)24);

                foreach (int value in new[] { 0, 768, 0, 0, 0, 0 })
                {
                    w.Write(value);
                }
            }))));
        byte[] second = frame.Select(b => (byte)(255 - b)).ToArray();
        byte[] body = [.. Encoding.ASCII.GetBytes("AVI "), .. header, .. List("movi", Chunk("00db", frame), Chunk("00db", second))];

        return Chunk("RIFF", body);
    }

    private static byte[] Bytes(Action<BinaryWriter> write)
    {
        using var stream = new MemoryStream();

        using (var writer = new BinaryWriter(stream, Encoding.ASCII, true))
        {
            write(writer);
        }

        return stream.ToArray();
    }

    private static void FourCC(BinaryWriter writer, string value) => writer.Write(Encoding.ASCII.GetBytes(value));

    private static byte[] Chunk(string name, byte[] content) => Bytes(w =>
    {
        FourCC(w, name);
        w.Write(content.Length);
        w.Write(content);

        if (content.Length % 2 != 0)
        {
            w.Write((byte)0);
        }
    });

    private static byte[] List(string kind, params byte[][] chunks) => Chunk("LIST", Bytes(w =>
    {
        FourCC(w, kind);

        foreach (var chunk in chunks)
        {
            w.Write(chunk);
        }
    }));
}
