using System.Globalization;

namespace LogHound.Generator
{
    class Program
    {
        static int Main(string[] args)
        {
            if (args.Length < 2 || !int.TryParse(args[1], out int lineCount) || lineCount <= 0)
            {
                Console.WriteLine("Использование: LogHound.Generator <путь_к_файлу> <число_строк> [seed]");
                return 1;
            }

            string filePath = args[0];
            Random random = (args.Length >= 3 && int.TryParse(args[2], out int seed))
                ? new Random(seed)
                : new Random();

            string[] ips = Enumerable.Range(1, 25)
                .Select(i => $"192.168.1.{i + 10}")
                .ToArray();

            string[] methods = { "GET", "POST", "PUT", "DELETE" };
            string[] paths = { "/index.html", "/about", "/login", "/api/items", "/profile", "/admin" };
            int[] normalStatuses = { 200, 200, 200, 200, 201, 404, 500 };

            string attackerIp = "10.0.0.99";
            int attackLength = 8;
            int attackStart = lineCount > attackLength ? random.Next(0, lineCount - attackLength) : 0;

            var currentTime = new DateTimeOffset(2026, 12, 1, 10, 0, 0, TimeSpan.FromHours(3));
            var lines = new List<string>(lineCount);

            for (int i = 0; i < lineCount; i++)
            {
                bool isAttackLine = i >= attackStart && i < attackStart + attackLength;

                string ip;
                string method;
                string path;
                int status;

                if (isAttackLine)
                {
                    ip = attackerIp;
                    method = "POST";
                    path = "/login";
                    status = 401;
                    currentTime = currentTime.AddSeconds(1); // 8 запросов уложатся в 8 секунд (<= 10 сек)
                }
                else
                {
                    ip = ips[random.Next(ips.Length)];
                    method = methods[random.Next(methods.Length)];
                    path = paths[random.Next(paths.Length)];
                    status = normalStatuses[random.Next(normalStatuses.Length)];
                    currentTime = currentTime.AddSeconds(random.Next(1, 5));
                }

                int size = random.Next(128, 4096);
                string formattedTime = currentTime.ToString("dd/MMM/yyyy:HH:mm:ss zzz", CultureInfo.InvariantCulture);

                lines.Add($"{ip} - - [{formattedTime}] \"{method} {path} HTTP/1.1\" {status} {size}");
            }

            try
            {
                string? directory = Path.GetDirectoryName(Path.GetFullPath(filePath));
                if (!string.IsNullOrEmpty(directory))
                {
                    Directory.CreateDirectory(directory);
                }

                File.WriteAllLines(filePath, lines);
                Console.WriteLine($"Сгенерировано строк: {lines.Count} -> {filePath}");
                return 0;
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Ошибка при записи файла: {ex.Message}");
                return 1;
            }
        }
    }
}
