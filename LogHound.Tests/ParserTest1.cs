namespace LogHound.Tests;

using Xunit;
using LogHound.Core;

public class ParserTest1
{
    [Theory]
    [InlineData("192.168.1.10 - - [10/Oct/2023:13:55:36 +0300] \"GET /index.html HTTP/1.1\" 200 2326", true)]
    [InlineData("", false)]
    [InlineData("   ", false)]
    [InlineData("Это просто какой-то текст", false)]
    [InlineData("192.168.1.10 - - [10/Oct/2023:13:55:36 +0300] \"GET /index.html", false)]
    public void TryParse_ReturnsExpected(string line, bool expected)
    {
        var result = LogParser.TryParse(line, out _);
        Assert.Equal(expected, result);
    }

    [Fact]
    public void TryParse_ValidLine_FillsFields()
    {
        var line = "192.168.1.10 - - [10/Oct/2023:13:55:36 +0300] \"GET /index.html HTTP/1.1\" 200 2326";

        Assert.True(LogParser.TryParse(line, out var entry));
        Assert.Equal("192.168.1.10", entry.Ip);
        Assert.Equal("GET", entry.Method);
        Assert.Equal("/index.html", entry.Path);
        Assert.Equal(200, entry.Status);
        Assert.Equal(new DateTimeOffset(2023, 10, 10, 13, 55, 36, TimeSpan.FromHours(3)), entry.Time);
    }
}
