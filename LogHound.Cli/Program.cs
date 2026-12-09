using LogHound.Core;

namespace LogHound.Cli
{
    class Program
    {
        static int Main(string[] args)
        {
            string? filePath = null;
            var codes = new HashSet<int> { 401 };
            int threshold = 5;
            int windowSeconds = 60;
            string? reportPath = null;

            for (int i = 0; i < args.Length; i++)
            {
                if (args[i] == "--codes")
                {
                    if (i + 1 >= args.Length)
                    {
                        Console.WriteLine("Ошибка: не указаны коды после --codes.");
                        return 1;
                    }

                    codes.Clear();
                    foreach (var part in args[++i].Split(',', StringSplitOptions.RemoveEmptyEntries))
                    {
                        if (!int.TryParse(part.Trim(), out int code))
                        {
                            Console.WriteLine($"Ошибка: '{part}' не является числом.");
                            return 1;
                        }
                        codes.Add(code);
                    }
                }
                else if (args[i] == "--threshold")
                {
                    if (i + 1 >= args.Length || !int.TryParse(args[++i], out threshold) || threshold < 1)
                    {
                        Console.WriteLine("Ошибка: значение --threshold должно быть числом не меньше 1.");
                        return 1;
                    }
                }
                else if (args[i] == "--window")
                {
                    if (i + 1 >= args.Length || !int.TryParse(args[++i], out windowSeconds) || windowSeconds < 0)
                    {
                        Console.WriteLine("Ошибка: значение --window должно быть корректным числом.");
                        return 1;
                    }
                }
                else if (args[i] == "--report")
                {
                    if (i + 1 >= args.Length || string.IsNullOrWhiteSpace(args[i + 1]))
                    {
                        Console.WriteLine("Ошибка: не указан путь к файлу отчёта после --report.");
                        return 1;
                    }
                    reportPath = args[++i];
                }
                else if (filePath == null)
                {
                    filePath = args[i];
                }
            }

            if (string.IsNullOrWhiteSpace(filePath))
            {
                Console.WriteLine("Ошибка: Не передан путь к файлу.");
                return 1;
            }

            int totalLines = 0;
            int parsedLines = 0;
            int unparsedLines = 0;
            var entries = new List<LogEntry>();

            try
            {
                foreach (string line in File.ReadLines(filePath))
                {
                    totalLines++;

                    if (LogParser.TryParse(line, out LogEntry entry))
                    {
                        parsedLines++;
                        entries.Add(entry);
                    }
                    else
                    {
                        unparsedLines++;
                    }
                }

                Console.WriteLine($"Всего строк: {totalLines}");
                Console.WriteLine($"Разобрано: {parsedLines}");
                Console.WriteLine($"Не разобрано: {unparsedLines}");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Произошла ошибка при чтении файла: {ex.Message}");
                return 1;
            }

            var detector = new FailedRequestDetector();
            var findings = detector.Detect(entries, codes, threshold, TimeSpan.FromSeconds(windowSeconds));

            Console.WriteLine($"Подозрительных IP: {findings.Count}");
            foreach (var f in findings)
            {
                Console.WriteLine($"{f.Ip} — {f.Count} запросов (с {f.First:o} по {f.Last:o})");
            }

            if (reportPath != null)
            {
                try
                {
                    var lines = new List<string> { "ip,count,first,last" };
                    foreach (var f in findings)
                    {
                        lines.Add($"{f.Ip},{f.Count},{f.First:o},{f.Last:o}");
                    }
                    File.WriteAllLines(reportPath, lines);
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"Ошибка при записи отчёта: {ex.Message}");
                    return 1;
                }
            }


            return 0;
        }
    }
}
