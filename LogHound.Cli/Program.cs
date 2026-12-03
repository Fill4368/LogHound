// See https://aka.ms/new-console-template for more information
using LogHound.Core;

namespace LogHound.Cli
{
    class Program
    {
        static int Main(string[] args)
        {
             if (args.Length == 0)
            {
                Console.WriteLine("Ошибка: Не передан путь к файлу.");
                return 1;
            }

            string filePath = args[0];

            int totalLines = 0;
            int parsedLines = 0;
            int unparsedLines = 0;

            try
            {
                foreach (string line in File.ReadLines(filePath))
                {
                    totalLines++;

                    if (LogParser.TryParse(line, out LogEntry _))
                    {
                        parsedLines++;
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
            return 0;
        }
    }
}