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
