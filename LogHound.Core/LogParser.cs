using System;
using System.Globalization;
using System.Text.RegularExpressions;

namespace LogHound.Core
{
    public static class LogParser
    {
        public static bool TryParse(string line, out LogEntry entry)
        {
            entry = null!;

            if (string.IsNullOrWhiteSpace(line))
                return false;

            var parts = line.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length != 10)
                return false;

            if (parts[1] != "-" || parts[2] != "-")
                return false;

            if (!parts[3].StartsWith('[') || !parts[4].EndsWith(']'))
                return false;

            var dateText = $"{parts[3][1..]} {parts[4][..^1]}";
            if (!DateTimeOffset.TryParseExact(dateText, "dd/MMM/yyyy:HH:mm:ss zzz", CultureInfo.InvariantCulture, DateTimeStyles.None, out var time))
                return false;

            if (!parts[5].StartsWith('"') || !parts[7].EndsWith('"'))
                return false;

            if (!int.TryParse(parts[8], out var status) || !int.TryParse(parts[9], out _))
                return false;

            entry = new LogEntry
            {
                Ip = parts[0],
                Time = time,
                Method = parts[5][1..],
                Path = parts[6],
                Status = status
            };

            return true;
        }
    }
}