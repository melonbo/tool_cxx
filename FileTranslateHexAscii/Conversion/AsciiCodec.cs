using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace FileTranslateHexAscii.Conversion
{
    /// <summary>ASCII 文本的表示格式。</summary>
    public enum AsciiFormat
    {
        /// <summary>十六进制，如 48 65 6C 6C 6F。</summary>
        Hex = 0,

        /// <summary>十进制，如 72 101 108 108 111。</summary>
        Decimal = 1
    }

    /// <summary>解码失败时抛出的异常，带出错位置信息。</summary>
    public sealed class AsciiDecodeException : Exception
    {
        public AsciiDecodeException(string message, long lineNumber, string lineText)
            : base(BuildMessage(message, lineNumber, lineText))
        {
            LineNumber = lineNumber;
            LineText = lineText;
        }

        public long LineNumber { get; private set; }

        public string LineText { get; private set; }

        private static string BuildMessage(string message, long lineNumber, string lineText)
        {
            string trimmed = lineText ?? string.Empty;
            if (trimmed.Length > 60)
            {
                trimmed = trimmed.Substring(0, 60) + "...";
            }

            return string.Format(CultureInfo.CurrentCulture, "第 {0} 行解析失败：{1}（内容：{2}）", lineNumber, message, trimmed);
        }
    }

    /// <summary>二进制 -&gt; ASCII 文本的编码选项。</summary>
    public sealed class EncodeOptions
    {
        public AsciiFormat Format { get; set; }

        /// <summary>十六进制使用大写字母。</summary>
        public bool UpperCaseHex { get; set; }

        /// <summary>字节之间的分隔符，例如 " "、""、","。</summary>
        public string Separator { get; set; }

        /// <summary>每个字节的前缀，例如 "0x"（用于 C 数组风格输出）。</summary>
        public string Prefix { get; set; }

        /// <summary>每行输出的字节数，0 表示全部输出为一行。</summary>
        public int BytesPerLine { get; set; }

        /// <summary>是否在每行开头输出偏移列（8 位十六进制 + 两个空格）。</summary>
        public bool WriteOffset { get; set; }

        public EncodeOptions()
        {
            Format = AsciiFormat.Hex;
            UpperCaseHex = true;
            Separator = " ";
            Prefix = string.Empty;
            BytesPerLine = 16;
            WriteOffset = false;
        }

        public EncodeOptions Clone()
        {
            return new EncodeOptions
            {
                Format = Format,
                UpperCaseHex = UpperCaseHex,
                Separator = Separator ?? string.Empty,
                Prefix = Prefix ?? string.Empty,
                BytesPerLine = BytesPerLine,
                WriteOffset = WriteOffset
            };
        }
    }

    /// <summary>ASCII 文本 -&gt; 二进制的解码选项。</summary>
    public sealed class DecodeOptions
    {
        public AsciiFormat Format { get; set; }

        /// <summary>忽略每行开头的偏移列（形如 00000010: 或 00000010  ）。</summary>
        public bool SkipLineOffset { get; set; }

        /// <summary>忽略行尾 '|' 之后的 ASCII 预览列。</summary>
        public bool SkipAsciiPreview { get; set; }

        /// <summary>十六进制模式下遇到奇数个十六进制字符时是否报错（false 表示忽略最后一个字符）。</summary>
        public bool StrictHexPair { get; set; }

        public DecodeOptions()
        {
            Format = AsciiFormat.Hex;
            SkipLineOffset = true;
            SkipAsciiPreview = true;
            StrictHexPair = true;
        }

        public DecodeOptions Clone()
        {
            return new DecodeOptions
            {
                Format = Format,
                SkipLineOffset = SkipLineOffset,
                SkipAsciiPreview = SkipAsciiPreview,
                StrictHexPair = StrictHexPair
            };
        }
    }

    /// <summary>
    /// 二进制文件与 ASCII 文本（十六进制 / 十进制）之间的流式转换。
    /// 全部按块读写，可以处理远大于内存的文件。
    /// </summary>
    public static class AsciiCodec
    {
        private const int ChunkSize = 64 * 1024;
        private const long ProgressInterval = 1024 * 1024;

        // 偏移列必须满足以下之一才剥离，避免把正常数据误当成偏移：
        // 1) 4~16 位十六进制 + 显式分隔符 ':' 或 '-' + 空白；
        // 2) 8~16 位十六进制 + 两个及以上空白（标准 hexdump 风格）。
        private static readonly Regex OffsetRegex = new Regex(
            @"^\s*(?:[0-9A-Fa-f]{4,16}\s*[:\-]\s+|[0-9A-Fa-f]{8,16}\s{2,})", RegexOptions.Compiled);

        // 去掉 "0x" / "0X" 字节前缀（C 数组风格输出）。
        private static readonly Regex HexPrefixRegex = new Regex(
            @"0[xX](?=[0-9A-Fa-f])", RegexOptions.Compiled);

        private static readonly char[] DecimalSeparators = new char[]
        {
            ' ', '\t', '\r', '\n', ',', ';', ':', '|', '\0'
        };

        /// <summary>把二进制文件转换成 ASCII 文本文件，返回写入的字符数。</summary>
        public static long EncodeFile(string inputPath, string outputPath, EncodeOptions options,
            IProgress<ConvertProgress> progress, CancellationToken cancellationToken)
        {
            if (inputPath == null) throw new ArgumentNullException("inputPath");
            if (outputPath == null) throw new ArgumentNullException("outputPath");
            if (options == null) throw new ArgumentNullException("options");

            string separator = options.Separator ?? string.Empty;
            string prefix = options.Prefix ?? string.Empty;
            int bytesPerLine = options.BytesPerLine > 0 ? options.BytesPerLine : 0;
            string hexFormat = options.UpperCaseHex ? "X2" : "x2";
            long total = new FileInfo(inputPath).Length;

            using (FileStream input = new FileStream(inputPath, FileMode.Open, FileAccess.Read, FileShare.Read, ChunkSize))
            using (StreamWriter writer = CreateWriter(outputPath))
            {
                byte[] buffer = new byte[ChunkSize];
                StringBuilder line = new StringBuilder(bytesPerLine > 0 ? bytesPerLine * 4 : 1024);
                long writtenChars = 0;
                long processed = 0;
                long nextReport = ProgressInterval;
                long offset = 0;
                int inLine = 0;
                bool firstInLine = true;

                int read;
                while ((read = input.Read(buffer, 0, buffer.Length)) > 0)
                {
                    cancellationToken.ThrowIfCancellationRequested();

                    for (int i = 0; i < read; i++)
                    {
                        byte value = buffer[i];

                        if (bytesPerLine > 0 && inLine == 0)
                        {
                            if (offset > 0)
                            {
                                line.Append(Environment.NewLine);
                            }

                            if (options.WriteOffset)
                            {
                                line.Append(offset.ToString("X8", CultureInfo.InvariantCulture));
                                line.Append("  ");
                            }

                            firstInLine = true;
                        }

                        if (!firstInLine)
                        {
                            line.Append(separator);
                        }

                        firstInLine = false;
                        line.Append(prefix);

                        if (options.Format == AsciiFormat.Decimal)
                        {
                            line.Append(value.ToString(CultureInfo.InvariantCulture));
                        }
                        else
                        {
                            line.Append(value.ToString(hexFormat, CultureInfo.InvariantCulture));
                        }

                        inLine++;
                        offset++;

                        if (bytesPerLine > 0 && inLine == bytesPerLine)
                        {
                            inLine = 0;
                        }
                    }

                    processed += read;
                    if (line.Length >= 1 << 20 || processed >= nextReport)
                    {
                        writer.Write(line.ToString());
                        writtenChars += line.Length;
                        line.Length = 0;
                        nextReport = processed + ProgressInterval;
                        ReportProgress(progress, processed, total);
                    }
                }

                if (line.Length > 0)
                {
                    writer.Write(line.ToString());
                    writtenChars += line.Length;
                    line.Length = 0;
                }

                writer.Flush();
                ReportProgress(progress, processed, total);
                return writtenChars;
            }
        }

        /// <summary>把 ASCII 文本文件转换回二进制文件，返回写入的字节数。</summary>
        public static long DecodeFile(string inputPath, string outputPath, DecodeOptions options,
            IProgress<ConvertProgress> progress, CancellationToken cancellationToken)
        {
            if (inputPath == null) throw new ArgumentNullException("inputPath");
            if (outputPath == null) throw new ArgumentNullException("outputPath");
            if (options == null) throw new ArgumentNullException("options");

            long total = new FileInfo(inputPath).Length;

            using (StreamReader reader = CreateReader(inputPath))
            using (FileStream output = new FileStream(outputPath, FileMode.Create, FileAccess.Write, FileShare.None, ChunkSize))
            {
                byte[] outBuffer = new byte[ChunkSize];
                int outIndex = 0;
                long processed = 0;
                long nextReport = ProgressInterval;
                long lineNumber = 0;
                string text;

                while ((text = reader.ReadLine()) != null)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    lineNumber++;
                    processed += text.Length + 2;

                    string line = PrepareLine(text, options);
                    if (line.Length == 0)
                    {
                        continue;
                    }

                    if (options.Format == AsciiFormat.Decimal)
                    {
                        foreach (byte value in ParseDecimalLine(line, lineNumber))
                        {
                            outBuffer[outIndex++] = value;
                            if (outIndex == outBuffer.Length)
                            {
                                output.Write(outBuffer, 0, outIndex);
                                outIndex = 0;
                            }
                        }
                    }
                    else
                    {
                        outIndex = ParseHexLine(line, lineNumber, options, outBuffer, outIndex, output);
                    }

                    if (processed >= nextReport)
                    {
                        nextReport = processed + ProgressInterval;
                        ReportProgress(progress, processed, total);
                    }
                }

                if (outIndex > 0)
                {
                    output.Write(outBuffer, 0, outIndex);
                }

                output.Flush();
                ReportProgress(progress, Math.Max(processed, total), total);
                return output.Length;
            }
        }

        /// <summary>把内存中的字节数组转成 ASCII 文本，用于界面预览。</summary>
        public static string EncodeBytes(byte[] data, EncodeOptions options)
        {
            if (data == null) throw new ArgumentNullException("data");
            if (options == null) throw new ArgumentNullException("options");

            string separator = options.Separator ?? string.Empty;
            string prefix = options.Prefix ?? string.Empty;
            int bytesPerLine = options.BytesPerLine > 0 ? options.BytesPerLine : 0;
            string hexFormat = options.UpperCaseHex ? "X2" : "x2";

            StringBuilder builder = new StringBuilder(Math.Min(data.Length * 4 + 16, 1 << 20));
            for (int i = 0; i < data.Length; i++)
            {
                if (bytesPerLine > 0 && i > 0 && i % bytesPerLine == 0)
                {
                    builder.Append(Environment.NewLine);
                    if (options.WriteOffset)
                    {
                        builder.Append(((long)i).ToString("X8", CultureInfo.InvariantCulture));
                        builder.Append("  ");
                    }
                }
                else if (i > 0)
                {
                    builder.Append(separator);
                }

                builder.Append(prefix);

                if (options.Format == AsciiFormat.Decimal)
                {
                    builder.Append(data[i].ToString(CultureInfo.InvariantCulture));
                }
                else
                {
                    builder.Append(data[i].ToString(hexFormat, CultureInfo.InvariantCulture));
                }
            }

            if (bytesPerLine > 0 && options.WriteOffset && data.Length > 0)
            {
                builder.Insert(0, "00000000  ");
            }

            return builder.ToString();
        }

        /// <summary>把 ASCII 文本解析成字节数组，用于界面预览。</summary>
        public static byte[] DecodeText(string text, DecodeOptions options)
        {
            if (text == null) throw new ArgumentNullException("text");
            if (options == null) throw new ArgumentNullException("options");

            List<byte> result = new List<byte>();
            string[] lines = text.Replace("\r\n", "\n").Replace('\r', '\n').Split('\n');
            for (int i = 0; i < lines.Length; i++)
            {
                string line = PrepareLine(lines[i], options);
                if (line.Length == 0)
                {
                    continue;
                }

                if (options.Format == AsciiFormat.Decimal)
                {
                    foreach (byte value in ParseDecimalLine(line, i + 1))
                    {
                        result.Add(value);
                    }
                }
                else
                {
                    foreach (byte value in ParseHexEnumerable(line, i + 1, options))
                    {
                        result.Add(value);
                    }
                }
            }

            return result.ToArray();
        }

        private static StreamWriter CreateWriter(string outputPath)
        {
            string directory = Path.GetDirectoryName(Path.GetFullPath(outputPath));
            if (!string.IsNullOrEmpty(directory) && !Directory.Exists(directory))
            {
                Directory.CreateDirectory(directory);
            }

            // 纯 ASCII 文本，不写 BOM，避免解码时把 BOM 当成数据。
            return new StreamWriter(new FileStream(outputPath, FileMode.Create, FileAccess.Write, FileShare.None, ChunkSize),
                new UTF8Encoding(false, true), ChunkSize);
        }

        private static StreamReader CreateReader(string inputPath)
        {
            return new StreamReader(new FileStream(inputPath, FileMode.Open, FileAccess.Read, FileShare.Read, ChunkSize),
                Encoding.UTF8, true, ChunkSize);
        }

        private static string PrepareLine(string text, DecodeOptions options)
        {
            string line = text;

            if (options.SkipAsciiPreview)
            {
                int bar = line.IndexOf('|');
                if (bar >= 0)
                {
                    line = line.Substring(0, bar);
                }
            }

            if (options.SkipLineOffset)
            {
                Match match = OffsetRegex.Match(line);
                if (match.Success)
                {
                    line = line.Substring(match.Length);
                }
            }

            if (options.Format == AsciiFormat.Hex)
            {
                // 十六进制文本里出现字母 x 只可能是 "0x" 前缀，直接去掉。
                line = HexPrefixRegex.Replace(line, string.Empty);
            }

            return line.Trim();
        }

        private static IEnumerable<byte> ParseDecimalLine(string line, long lineNumber)
        {
            string[] tokens = line.Split(DecimalSeparators, StringSplitOptions.RemoveEmptyEntries);
            foreach (string raw in tokens)
            {
                string token = raw.Trim();
                if (token.Length == 0)
                {
                    continue;
                }

                int value;
                if (!int.TryParse(token, NumberStyles.Integer, CultureInfo.InvariantCulture, out value))
                {
                    throw new AsciiDecodeException(string.Format(CultureInfo.CurrentCulture, "“{0}”不是有效的十进制数", token), lineNumber, line);
                }

                if (value < 0 || value > 255)
                {
                    throw new AsciiDecodeException(string.Format(CultureInfo.CurrentCulture, "数值 {0} 超出 0~255 范围", value), lineNumber, line);
                }

                yield return (byte)value;
            }
        }

        private static IEnumerable<byte> ParseHexEnumerable(string line, long lineNumber, DecodeOptions options)
        {
            foreach (byte value in ParseHexCore(line, lineNumber, options))
            {
                yield return value;
            }
        }

        /// <summary>
        /// 解析一行十六进制文本，直接写入 outBuffer；写满时刷到 output 并返回新的写入位置。
        /// </summary>
        private static int ParseHexLine(string line, long lineNumber, DecodeOptions options,
            byte[] outBuffer, int outIndex, FileStream output)
        {
            int index = outIndex;
            int pending = -1;

            for (int i = 0; i < line.Length; i++)
            {
                char c = line[i];
                int digit = HexDigitValue(c);
                if (digit < 0)
                {
                    if (IsHexIgnorable(c))
                    {
                        continue;
                    }

                    throw new AsciiDecodeException(string.Format(CultureInfo.CurrentCulture, "出现非法字符 '{0}'", c), lineNumber, line);
                }

                if (pending < 0)
                {
                    pending = digit;
                    continue;
                }

                outBuffer[index++] = (byte)((pending << 4) | digit);
                pending = -1;

                if (index == outBuffer.Length)
                {
                    output.Write(outBuffer, 0, index);
                    index = 0;
                }
            }

            if (pending >= 0)
            {
                if (options.StrictHexPair)
                {
                    throw new AsciiDecodeException("十六进制字符个数为奇数，无法组成完整字节", lineNumber, line);
                }
            }

            return index;
        }

        private static IEnumerable<byte> ParseHexCore(string line, long lineNumber, DecodeOptions options)
        {
            int pending = -1;
            for (int i = 0; i < line.Length; i++)
            {
                char c = line[i];
                int digit = HexDigitValue(c);
                if (digit < 0)
                {
                    if (IsHexIgnorable(c))
                    {
                        continue;
                    }

                    throw new AsciiDecodeException(string.Format(CultureInfo.CurrentCulture, "出现非法字符 '{0}'", c), lineNumber, line);
                }

                if (pending < 0)
                {
                    pending = digit;
                    continue;
                }

                yield return (byte)((pending << 4) | digit);
                pending = -1;
            }

            if (pending >= 0 && options.StrictHexPair)
            {
                throw new AsciiDecodeException("十六进制字符个数为奇数，无法组成完整字节", lineNumber, line);
            }
        }

        private static int HexDigitValue(char c)
        {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        }

        private static bool IsHexIgnorable(char c)
        {
            switch (c)
            {
                case ' ':
                case '\t':
                case '\r':
                case '\n':
                case ',':
                case ';':
                case ':':
                case '-':
                case '_':
                    return true;
                default:
                    return false;
            }
        }

        private static void ReportProgress(IProgress<ConvertProgress> progress, long processed, long total)
        {
            if (progress != null)
            {
                progress.Report(new ConvertProgress(processed, total));
            }
        }
    }
}
