using Lab4.Demo;
using NUnit.Framework;

namespace Lab4.Tests;

[NonParallelizable]
public class RootDemoTests
{
    [Test]
    public void CsvContainsEmptyAndNonemptyGroupsAndCannotBeOverwritten()
    {
        var directory = Directory.CreateTempSubdirectory("lab4-");
        string path = Path.Combine(directory.FullName, "корни 67.csv");
        try
        {
            RootDemo.Range(67, path, CancellationToken.None);
            var rows = File.ReadAllLines(path);
            Assert.That(rows, Has.Length.EqualTo(67));
            Assert.That(rows[0], Is.EqualTo("n;phi;count;roots"));
            Assert.That(rows[1], Is.EqualTo("2;1;1;1"));
            Assert.That(rows[7], Is.EqualTo("8;4;0;"));
            Assert.That(rows[66], Is.EqualTo("67;66;20;2 32 61 18 20 13 7 28 46 50 63 51 12 48 31 57 41 11 44 34"));
            Assert.Throws<IOException>(() => RootDemo.Range(2, path, CancellationToken.None));
            Assert.That(File.ReadAllLines(path), Is.EqualTo(rows));
        }
        finally
        {
            File.Delete(path);
            directory.Delete();
        }
    }

    [Test]
    public void SingleModulusStopsDuringOutput()
    {
        using var cancellation = new CancellationTokenSource();
        var original = Console.Out;
        using var writer = new CancelOnFirstRoot(cancellation);
        try
        {
            Console.SetOut(writer);
            Assert.Throws<OperationCanceledException>(() => RootDemo.Show(67, cancellation.Token));
        }
        finally
        {
            Console.SetOut(original);
        }
    }

    private sealed class CancelOnFirstRoot(CancellationTokenSource cancellation) : StringWriter
    {
        public override void Write(string? value)
        {
            if (value == "2 ")
            {
                cancellation.Cancel();
            }

            base.Write(value);
        }
    }

    [Test]
    public void CancelledExportLeavesNoFiles()
    {
        var directory = Directory.CreateTempSubdirectory("lab4-");
        string path = Path.Combine(directory.FullName, "roots.csv");
        try
        {
            Assert.Throws<OperationCanceledException>(() => RootDemo.Range(67, path, new CancellationToken(true)));
            Assert.That(directory.GetFiles(), Is.Empty);
        }
        finally
        {
            File.Delete(path);
            directory.Delete();
        }
    }
}
