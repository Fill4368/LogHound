using LogHound.Core;
using Xunit;

namespace LogHound.Tests;

public class FailedRequestDetectorTests
{
    private readonly FailedRequestDetector _detector = new();

    private static LogEntry Entry(string ip, int second, int status = 401)
    {
        return new LogEntry
        {
            Ip = ip,
            Time = DateTimeOffset.UnixEpoch.AddSeconds(second),
            Method = "POST",
            Path = "/login",
            Status = status
        };
    }

    // 1. Ровно threshold записей в окне — находка есть
    [Fact]
    public void Detect_ExactlyThresholdEntriesWithinWindow_FindsAttack()
    {
        var entries = new[]
        {
            Entry("192.0.2.1", 0),
            Entry("192.0.2.1", 4),
            Entry("192.0.2.1", 10)
        };

        var findings = _detector.Detect(
            entries, new HashSet<int> { 401 }, 3,
            TimeSpan.FromSeconds(10));

        var finding = Assert.Single(findings);

        Assert.Equal("192.0.2.1", finding.Ip);
        Assert.Equal(3, finding.Count);
        Assert.Equal(DateTimeOffset.UnixEpoch, finding.First);
        Assert.Equal(DateTimeOffset.UnixEpoch.AddSeconds(10), finding.Last);
    }

    // 2. На одну запись меньше threshold — находки нет
    [Fact]
    public void Detect_OneEntryBelowThreshold_DoesNotFindAttack()
    {
        var entries = new[]
        {
            Entry("192.0.2.1", 0),
            Entry("192.0.2.1", 5)
        };

        var findings = _detector.Detect(
            entries, new HashSet<int> { 401 }, 3,
            TimeSpan.FromSeconds(10));

        Assert.Empty(findings);
    }

    // 3. Записи подряд, но шире окна — находки нет
    [Fact]
    public void Detect_EntriesSpreadWiderThanWindow_DoesNotFindAttack()
    {
        var entries = new[]
        {
            Entry("192.0.2.1", 0),
            Entry("192.0.2.1", 6),
            Entry("192.0.2.1", 12)
        };

        var findings = _detector.Detect(
            entries, new HashSet<int> { 401 }, 3,
            TimeSpan.FromSeconds(10));

        Assert.Empty(findings);
    }

    // 4. Два IP — атака только у одного
    [Fact]
    public void Detect_TwoIps_FindsAttackOnlyForOneIp()
    {
        var entries = new[]
        {
            Entry("192.0.2.1", 0),
            Entry("192.0.2.2", 1),
            Entry("192.0.2.1", 2),
            Entry("192.0.2.2", 3),
            Entry("192.0.2.1", 4)
        };

        var finding = Assert.Single(_detector.Detect(
            entries, new HashSet<int> { 401 }, 3,
            TimeSpan.FromSeconds(10)));

        Assert.Equal("192.0.2.1", finding.Ip);
        Assert.Equal(3, finding.Count);
    }

    // 5. Записи пришли не по порядку времени
    [Fact]
    public void Detect_UnsortedEntries_UsesChronologicalOrder()
    {
        var entries = new[]
        {
            Entry("192.0.2.1", 10),
            Entry("192.0.2.1", 0),
            Entry("192.0.2.1", 5)
        };

        var finding = Assert.Single(_detector.Detect(
            entries, new HashSet<int> { 401 }, 3,
            TimeSpan.FromSeconds(10)));

        Assert.Equal(3, finding.Count);
        Assert.Equal(DateTimeOffset.UnixEpoch, finding.First);
        Assert.Equal(DateTimeOffset.UnixEpoch.AddSeconds(10), finding.Last);
    }

    // 6. Коды 401 и 403 считаются вместе
    [Fact]
    public void Detect_401And403_CountsBothCodesTogether()
    {
        var entries = new[]
        {
            Entry("192.0.2.1", 0, 401),
            Entry("192.0.2.1", 2, 403),
            Entry("192.0.2.1", 4, 401)
        };

        var finding = Assert.Single(_detector.Detect(
            entries, new HashSet<int> { 401, 403 }, 3,
            TimeSpan.FromSeconds(10)));

        Assert.Equal(3, finding.Count);
    }

    // 7. Только код 401 — код 403 не учитывается
    [Fact]
    public void Detect_Only401Selected_DoesNotCount403()
    {
        var entries = new[]
        {
            Entry("192.0.2.1", 0, 401),
            Entry("192.0.2.1", 2, 403),
            Entry("192.0.2.1", 4, 401)
        };

        var findings = _detector.Detect(


entries, new HashSet<int> { 401 }, 3,
            TimeSpan.FromSeconds(10));

        Assert.Empty(findings);
    }
}