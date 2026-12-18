using System;
using System.ComponentModel;
using System.Globalization;
using System.IO;
using System.Text;
using System.Threading;
using System.Windows.Forms;
using FileTranslateHexAscii.Conversion;

namespace FileTranslateHexAscii
{
    /// <summary>
    /// 主窗口：功能1 二进制 → ASCII 文本；功能2 ASCII 文本 → 二进制。
    /// </summary>
    public partial class MainForm : Form
    {
        private const int PreviewBytes = 512;

        private CancellationTokenSource _cts;
        private bool _busy;

        public MainForm()
        {
            InitializeComponent();
            WireEvents();
            InitOptions();
            SetStatus("就绪");
        }

        private void WireEvents()
        {
            encBtnInput.Click += OnEncBrowseInput;
            encBtnOutput.Click += OnEncBrowseOutput;
            encBtnConvert.Click += OnEncConvert;
            encBtnCancel.Click += OnCancel;
            encBtnPreview.Click += delegate { RefreshEncodePreview(); };
            encTxtInput.TextChanged += delegate { AutoFillOutputPath(encTxtInput, encTxtOutput, ".txt"); };

            decBtnInput.Click += OnDecBrowseInput;
            decBtnOutput.Click += OnDecBrowseOutput;
            decBtnConvert.Click += OnDecConvert;
            decBtnCancel.Click += OnCancel;
            decBtnPreview.Click += delegate { RefreshDecodePreview(); };
            decTxtInput.TextChanged += delegate { AutoFillOutputPath(decTxtInput, decTxtOutput, ".bin"); };

            encCmbFormat.SelectedIndexChanged += delegate { RefreshEncodePreview(); };
            encChkUpper.CheckedChanged += delegate { RefreshEncodePreview(); };
            encCmbSeparator.SelectedIndexChanged += delegate { RefreshEncodePreview(); };
            encNumPerLine.ValueChanged += delegate { RefreshEncodePreview(); };
            encChkOffset.CheckedChanged += delegate { RefreshEncodePreview(); };

            decCmbFormat.SelectedIndexChanged += delegate { RefreshDecodePreview(); };
            decChkSkipOffset.CheckedChanged += delegate { RefreshDecodePreview(); };
            decChkSkipPreview.CheckedChanged += delegate { RefreshDecodePreview(); };
            decChkStrict.CheckedChanged += delegate { RefreshDecodePreview(); };
        }

        private void InitOptions()
        {
            encCmbFormat.Items.Clear();
            encCmbFormat.Items.Add(new FormatItem("十六进制 (Hex)", AsciiFormat.Hex));
            encCmbFormat.Items.Add(new FormatItem("十进制 (Dec)", AsciiFormat.Decimal));
            encCmbFormat.SelectedIndex = 0;

            decCmbFormat.Items.Clear();
            decCmbFormat.Items.Add(new FormatItem("十六进制 (Hex)", AsciiFormat.Hex));
            decCmbFormat.Items.Add(new FormatItem("十进制 (Dec)", AsciiFormat.Decimal));
            decCmbFormat.SelectedIndex = 0;

            encCmbSeparator.Items.Clear();
            encCmbSeparator.Items.Add(new SeparatorItem("空格", " "));
            encCmbSeparator.Items.Add(new SeparatorItem("无", string.Empty));
            encCmbSeparator.Items.Add(new SeparatorItem("逗号", ","));
            encCmbSeparator.Items.Add(new SeparatorItem("0x 前缀", ", ", "0x"));
            encCmbSeparator.SelectedIndex = 0;
        }

        private EncodeOptions GetEncodeOptions()
        {
            EncodeOptions options = new EncodeOptions();
            options.Format = SelectedFormat(encCmbFormat);
            options.UpperCaseHex = encChkUpper.Checked;
            options.Separator = SelectedSeparator();
            options.Prefix = SelectedPrefix();
            options.BytesPerLine = (int)encNumPerLine.Value;
            options.WriteOffset = encChkOffset.Checked;
            return options;
        }

        private DecodeOptions GetDecodeOptions()
        {
            DecodeOptions options = new DecodeOptions();
            options.Format = SelectedFormat(decCmbFormat);
            options.SkipLineOffset = decChkSkipOffset.Checked;
            options.SkipAsciiPreview = decChkSkipPreview.Checked;
            options.StrictHexPair = decChkStrict.Checked;
            return options;
        }

        private static AsciiFormat SelectedFormat(ComboBox combo)
        {
            FormatItem item = combo.SelectedItem as FormatItem;
            return item != null ? item.Value : AsciiFormat.Hex;
        }

        private string SelectedSeparator()
        {
            SeparatorItem item = encCmbSeparator.SelectedItem as SeparatorItem;
            return item != null ? item.Value : " ";
        }

        private string SelectedPrefix()
        {
            SeparatorItem item = encCmbSeparator.SelectedItem as SeparatorItem;
            return item != null ? item.Prefix : string.Empty;
        }

        private static void AutoFillOutputPath(TextBox input, TextBox output, string extension)
        {
            string path = input.Text.Trim();
            if (path.Length == 0)
            {
                return;
            }

            // 只有当输出框为空或仍是上次自动填充的结果时才自动改写，避免覆盖用户手动选择的路径。
            if (output.Text.Trim().Length != 0 && !output.Text.StartsWith(path, StringComparison.OrdinalIgnoreCase))
            {
                return;
            }

            try
            {
                string full = Path.GetFullPath(path);
                output.Text = Path.ChangeExtension(full, extension);
            }
            catch (ArgumentException)
            {
                // 路径还没输完，忽略。
            }
        }

        private void OnEncBrowseInput(object sender, EventArgs e)
        {
            using (OpenFileDialog dialog = new OpenFileDialog())
            {
                dialog.Title = "选择要转换的二进制文件";
                dialog.Filter = "所有文件 (*.*)|*.*|二进制文件 (*.bin;*.dat;*.hex;*.pcm)|*.bin;*.dat;*.hex;*.pcm";
                if (dialog.ShowDialog(this) == DialogResult.OK)
                {
                    encTxtInput.Text = dialog.FileName;
                    encTxtOutput.Text = Path.ChangeExtension(dialog.FileName, ".txt");
                    RefreshEncodePreview();
                }
            }
        }

        private void OnEncBrowseOutput(object sender, EventArgs e)
        {
            using (SaveFileDialog dialog = new SaveFileDialog())
            {
                dialog.Title = "保存 ASCII 文件";
                dialog.Filter = "文本文件 (*.txt)|*.txt|所有文件 (*.*)|*.*";
                dialog.FileName = SuggestFileName(encTxtInput.Text, ".txt");
                if (dialog.ShowDialog(this) == DialogResult.OK)
                {
                    encTxtOutput.Text = dialog.FileName;
                }
            }
        }

        private void OnDecBrowseInput(object sender, EventArgs e)
        {
            using (OpenFileDialog dialog = new OpenFileDialog())
            {
                dialog.Title = "选择要转换的 ASCII 文件";
                dialog.Filter = "文本文件 (*.txt)|*.txt|所有文件 (*.*)|*.*";
                if (dialog.ShowDialog(this) == DialogResult.OK)
                {
                    decTxtInput.Text = dialog.FileName;
                    decTxtOutput.Text = Path.ChangeExtension(dialog.FileName, ".bin");
                    RefreshDecodePreview();
                }
            }
        }

        private void OnDecBrowseOutput(object sender, EventArgs e)
        {
            using (SaveFileDialog dialog = new SaveFileDialog())
            {
                dialog.Title = "保存二进制文件";
                dialog.Filter = "二进制文件 (*.bin)|*.bin|所有文件 (*.*)|*.*";
                dialog.FileName = SuggestFileName(decTxtInput.Text, ".bin");
                if (dialog.ShowDialog(this) == DialogResult.OK)
                {
                    decTxtOutput.Text = dialog.FileName;
                }
            }
        }

        private static string SuggestFileName(string inputPath, string extension)
        {
            string path = inputPath.Trim();
            if (path.Length == 0)
            {
                return "output" + extension;
            }

            try
            {
                return Path.GetFileName(Path.ChangeExtension(path, extension));
            }
            catch (ArgumentException)
            {
                return "output" + extension;
            }
        }

        private void OnEncConvert(object sender, EventArgs e)
        {
            string input = encTxtInput.Text.Trim();
            string output = encTxtOutput.Text.Trim();
            if (!ValidatePaths(input, output))
            {
                return;
            }

            EncodeOptions options = GetEncodeOptions();
            RunAsync(
                delegate(CancellationToken token, IProgress<ConvertProgress> progress)
                {
                    return AsciiCodec.EncodeFile(input, output, options, progress, token);
                },
                encProgress, encLblPercent, encBtnConvert, encBtnCancel,
                delegate(long result)
                {
                    SetStatus(string.Format(CultureInfo.CurrentCulture,
                        "转换完成：{0} → {1}，输出 {2} 个字符", Path.GetFileName(input), Path.GetFileName(output), result.ToString("N0", CultureInfo.CurrentCulture)));
                });
        }

        private void OnDecConvert(object sender, EventArgs e)
        {
            string input = decTxtInput.Text.Trim();
            string output = decTxtOutput.Text.Trim();
            if (!ValidatePaths(input, output))
            {
                return;
            }

            DecodeOptions options = GetDecodeOptions();
            RunAsync(
                delegate(CancellationToken token, IProgress<ConvertProgress> progress)
                {
                    return AsciiCodec.DecodeFile(input, output, options, progress, token);
                },
                decProgress, decLblPercent, decBtnConvert, decBtnCancel,
                delegate(long result)
                {
                    SetStatus(string.Format(CultureInfo.CurrentCulture,
                        "转换完成：{0} → {1}，输出 {2} 字节", Path.GetFileName(input), Path.GetFileName(output), result.ToString("N0", CultureInfo.CurrentCulture)));
                });
        }

        private void OnCancel(object sender, EventArgs e)
        {
            if (_cts != null)
            {
                _cts.Cancel();
                SetStatus("正在取消...");
            }
        }

        private bool ValidatePaths(string input, string output)
        {
            if (input.Length == 0)
            {
                ShowError("请先选择输入文件。");
                return false;
            }

            if (!File.Exists(input))
            {
                ShowError("输入文件不存在：" + input);
                return false;
            }

            if (output.Length == 0)
            {
                ShowError("请先指定输出文件。");
                return false;
            }

            try
            {
                if (string.Equals(Path.GetFullPath(input), Path.GetFullPath(output), StringComparison.OrdinalIgnoreCase))
                {
                    ShowError("输入文件和输出文件不能相同。");
                    return false;
                }
            }
            catch (ArgumentException ex)
            {
                ShowError("路径无效：" + ex.Message);
                return false;
            }

            return true;
        }

        private delegate long ConvertWork(CancellationToken token, IProgress<ConvertProgress> progress);

        private void RunAsync(ConvertWork work, ProgressBar bar, Label percentLabel, Button startButton,
            Button cancelButton, Action<long> onSuccess)
        {
            if (_busy)
            {
                return;
            }

            _busy = true;
            _cts = new CancellationTokenSource();
            CancellationToken token = _cts.Token;

            startButton.Enabled = false;
            cancelButton.Enabled = true;
            bar.Style = ProgressBarStyle.Continuous;
            bar.Value = 0;
            percentLabel.Text = "0%";
            SetStatus("正在转换...");

            Progress<ConvertProgress> progress = new Progress<ConvertProgress>(
                delegate(ConvertProgress p)
                {
                    if (p.IsIndeterminate)
                    {
                        bar.Style = ProgressBarStyle.Marquee;
                    }
                    else
                    {
                        bar.Style = ProgressBarStyle.Continuous;
                        bar.Value = p.Percent;
                        percentLabel.Text = p.Percent.ToString(CultureInfo.InvariantCulture) + "%";
                    }
                });

            BackgroundWorker worker = new BackgroundWorker();
            worker.WorkerReportsProgress = false;
            worker.DoWork += delegate(object s, DoWorkEventArgs args)
            {
                try
                {
                    args.Result = work(token, progress);
                }
                catch (OperationCanceledException)
                {
                    args.Cancel = true;
                }
            };
            worker.RunWorkerCompleted += delegate(object s, RunWorkerCompletedEventArgs args)
            {
                _busy = false;
                startButton.Enabled = true;
                cancelButton.Enabled = false;

                if (_cts != null)
                {
                    _cts.Dispose();
                    _cts = null;
                }

                if (args.Cancelled)
                {
                    bar.Value = 0;
                    percentLabel.Text = "0%";
                    SetStatus("已取消。");
                    return;
                }

                if (args.Error != null)
                {
                    bar.Value = 0;
                    percentLabel.Text = "0%";
                    Exception ex = args.Error;
                    SetStatus("转换失败：" + ex.Message);
                    ShowError(BuildErrorMessage(ex));
                    return;
                }

                bar.Value = 100;
                percentLabel.Text = "100%";
                long result = (long)args.Result;
                onSuccess(result);
            };

            worker.RunWorkerAsync();
        }

        private static string BuildErrorMessage(Exception ex)
        {
            AsciiDecodeException decode = ex as AsciiDecodeException;
            if (decode != null)
            {
                return decode.Message;
            }

            StringBuilder builder = new StringBuilder();
            builder.Append(ex.Message);
            Exception inner = ex.InnerException;
            if (inner != null)
            {
                builder.Append(Environment.NewLine).Append(inner.Message);
            }

            return builder.ToString();
        }

        private void RefreshEncodePreview()
        {
            if (_busy)
            {
                return;
            }

            string path = encTxtInput.Text.Trim();
            if (path.Length == 0 || !File.Exists(path))
            {
                encTxtPreview.Text = string.Empty;
                return;
            }

            try
            {
                byte[] data = ReadHead(path, PreviewBytes);
                encTxtPreview.Text = AsciiCodec.EncodeBytes(data, GetEncodeOptions());
                SetStatus(string.Format(CultureInfo.CurrentCulture, "预览：{0}（{1} 字节，共 {2} 字节）",
                    Path.GetFileName(path), data.Length.ToString("N0", CultureInfo.CurrentCulture),
                    new FileInfo(path).Length.ToString("N0", CultureInfo.CurrentCulture)));
            }
            catch (Exception ex)
            {
                encTxtPreview.Text = "预览失败：" + ex.Message;
            }
        }

        private void RefreshDecodePreview()
        {
            if (_busy)
            {
                return;
            }

            string path = decTxtInput.Text.Trim();
            if (path.Length == 0 || !File.Exists(path))
            {
                decTxtPreview.Text = string.Empty;
                return;
            }

            try
            {
                // 文本转二进制无法按字节精确截取，这里读取前 4 KB 文本做预览。
                string text = ReadHeadText(path, 4096);
                byte[] data = AsciiCodec.DecodeText(text, GetDecodeOptions());
                if (data.Length > PreviewBytes)
                {
                    Array.Resize(ref data, PreviewBytes);
                }

                decTxtPreview.Text = DescribeBytes(data);
                SetStatus(string.Format(CultureInfo.CurrentCulture, "预览：{0}（前 4 KB 文本解析出 {1} 字节）",
                    Path.GetFileName(path), data.Length.ToString("N0", CultureInfo.CurrentCulture)));
            }
            catch (Exception ex)
            {
                decTxtPreview.Text = "预览失败：" + ex.Message;
            }
        }

        private static string DescribeBytes(byte[] data)
        {
            StringBuilder builder = new StringBuilder();
            for (int i = 0; i < data.Length; i += 16)
            {
                builder.Append(((long)i).ToString("X8", CultureInfo.InvariantCulture));
                builder.Append("  ");

                StringBuilder ascii = new StringBuilder();
                for (int j = 0; j < 16; j++)
                {
                    if (i + j < data.Length)
                    {
                        byte value = data[i + j];
                        builder.Append(value.ToString("X2", CultureInfo.InvariantCulture));
                        ascii.Append(value >= 0x20 && value < 0x7F ? (char)value : '.');
                    }
                    else
                    {
                        builder.Append("  ");
                    }

                    builder.Append(j == 7 ? "  " : " ");
                }

                builder.Append(" |").Append(ascii).Append('|');
                builder.Append(Environment.NewLine);
            }

            return builder.ToString();
        }

        private static byte[] ReadHead(string path, int count)
        {
            using (FileStream stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            {
                byte[] buffer = new byte[count];
                int read = 0;
                while (read < count)
                {
                    int n = stream.Read(buffer, read, count - read);
                    if (n <= 0)
                    {
                        break;
                    }

                    read += n;
                }

                if (read < count)
                {
                    Array.Resize(ref buffer, read);
                }

                return buffer;
            }
        }

        private static string ReadHeadText(string path, int charCount)
        {
            using (StreamReader reader = new StreamReader(new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite),
                Encoding.UTF8, true))
            {
                char[] buffer = new char[charCount];
                int read = 0;
                while (read < charCount)
                {
                    int n = reader.Read(buffer, read, charCount - read);
                    if (n <= 0)
                    {
                        break;
                    }

                    read += n;
                }

                return new string(buffer, 0, read);
            }
        }

        private void SetStatus(string text)
        {
            lblStatus.Text = text;
            lblStatusRight.Text = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.CurrentCulture);
        }

        private void ShowError(string message)
        {
            MessageBox.Show(this, message, "错误", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            if (_cts != null)
            {
                _cts.Cancel();
            }

            base.OnFormClosing(e);
        }

        private sealed class FormatItem
        {
            private readonly string _text;

            public FormatItem(string text, AsciiFormat value)
            {
                _text = text;
                Value = value;
            }

            public AsciiFormat Value { get; private set; }

            public override string ToString()
            {
                return _text;
            }
        }

        private sealed class SeparatorItem
        {
            private readonly string _text;

            public SeparatorItem(string text, string value)
                : this(text, value, string.Empty)
            {
            }

            public SeparatorItem(string text, string value, string prefix)
            {
                _text = text;
                Value = value;
                Prefix = prefix;
            }

            public string Value { get; private set; }

            public string Prefix { get; private set; }

            public override string ToString()
            {
                return _text;
            }
        }
    }
}
