using System;
using System.Collections.Generic;
using System.Linq;

namespace LogHound.Core
{
    public class FailedRequestDetector
    {
        public IReadOnlyList<Finding> Detect(IEnumerable<LogEntry> entries, ISet<int> codes, int threshold, TimeSpan window)
        {
            if (threshold < 1)
                throw new ArgumentOutOfRangeException(nameof(threshold), "Порог должен быть не меньше 1.");

            if (entries == null || codes == null || codes.Count == 0)
                return Array.Empty<Finding>();

            var results = new List<Finding>();

            var groups = entries
                .Where(e => codes.Contains(e.Status))
                .GroupBy(e => e.Ip);

            foreach (var group in groups)
            {
                var sorted = group.OrderBy(e => e.Time).ToList();
                int left = 0;
                Finding? bestFinding = null;

                for (int right = 0; right < sorted.Count; right++)
                {
                    while (sorted[right].Time - sorted[left].Time > window)
                    {
                        left++;
                    }

                    int count = right - left + 1;
                    if (count >= threshold)
                    {
                        if (bestFinding == null || count > bestFinding.Count)
                        {
                            bestFinding = new Finding
                            {
                                Ip = group.Key,
                                Count = count,
                                First = sorted[left].Time,
                                Last = sorted[right].Time
                            };
                        }
                    }
                }

                if (bestFinding != null)
                {
                    results.Add(bestFinding);
                }
            }

            return results;
        }
    }
}
