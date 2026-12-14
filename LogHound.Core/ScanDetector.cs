using System;
namespace LogHound.Core

{
    public class ScanDetector
    {
        public IReadOnlyList<Finding> Detect(IEnumerable<LogEntry> entries, int threshold, TimeSpan window)
        {
            if (threshold < 1)
                throw new ArgumentOutOfRangeException(nameof(threshold), "threshold must be at least 1.");
            if (entries is null)
                throw new ArgumentNullException(nameof(entries));

            var findings = new List<Finding>();

            var byIp = entries
                .Where(e => e.Status == 404)
                .GroupBy(e => e.Ip);

            foreach (var group in byIp)
            {
                var seen = new HashSet<string>(StringComparer.Ordinal);
                var events = new List<DateTimeOffset>();

                foreach (var entry in group.OrderBy(e => e.Time))
                {
                    if (seen.Add(entry.Path))
                        events.Add(entry.Time);
                }

                var best = ScanWindow(events, window, threshold);
                if (best is null)
                    continue;

                var (first, last, count) = best.Value;
                findings.Add(new Finding
                {
                    Ip = group.Key,
                    Count = count,
                    First = first,
                    Last = last
                });
            }

            return findings;
        }

        private static (DateTimeOffset First, DateTimeOffset Last, int Count)? ScanWindow(
            List<DateTimeOffset> times, TimeSpan window, int threshold)
        {
            if (times.Count < threshold)
                return null;

            (DateTimeOffset, DateTimeOffset, int)? best = null;

            for (int start = 0; start < times.Count; start++)
            {
                for (int end = start; end < times.Count; end++)
                {
                    if (times[end] - times[start] > window)
                        break;

                    int count = end - start + 1;
                    if (count >= threshold &&
                        (best is null || count > best.Value.Item3))
                    {
                        best = (times[start], times[end], count);
                    }
                }
            }

            return best;
        }
    }
}