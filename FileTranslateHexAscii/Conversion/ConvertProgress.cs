using System;

namespace FileTranslateHexAscii.Conversion
{
    /// <summary>转换进度信息（以输入文件已读取的字节数为基准）。</summary>
    public sealed class ConvertProgress
    {
        public ConvertProgress(long processed, long total)
        {
            Processed = processed;
            Total = total;
        }

        /// <summary>已处理的输入字节数。</summary>
        public long Processed { get; private set; }

        /// <summary>输入总字节数，未知时为 -1。</summary>
        public long Total { get; private set; }

        public bool IsIndeterminate
        {
            get { return Total <= 0; }
        }

        public int Percent
        {
            get
            {
                if (Total <= 0)
                {
                    return 0;
                }

                long percent = Processed * 100 / Total;
                if (percent < 0)
                {
                    return 0;
                }

                return percent > 100 ? 100 : (int)percent;
            }
        }
    }
}
