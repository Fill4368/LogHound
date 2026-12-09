using System;

namespace LogHound.Core
{
    public class Finding
    {
        public string Ip = "";
        public int Count;
        public DateTimeOffset First;
        public DateTimeOffset Last;
    }
}
