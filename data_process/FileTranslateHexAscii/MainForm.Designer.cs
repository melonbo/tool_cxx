namespace FileTranslateHexAscii
{
    partial class MainForm
    {
        private System.ComponentModel.IContainer components = null;

        protected override void Dispose(bool disposing)
        {
            if (disposing && (components != null))
            {
                components.Dispose();
            }

            base.Dispose(disposing);
        }

        #region Windows Form Designer generated code

        private void InitializeComponent()
        {
            this.tabControl = new System.Windows.Forms.TabControl();
            this.tabPageEncode = new System.Windows.Forms.TabPage();
            this.tabPageDecode = new System.Windows.Forms.TabPage();
            this.statusStrip = new System.Windows.Forms.StatusStrip();
            this.lblStatus = new System.Windows.Forms.ToolStripStatusLabel();
            this.lblStatusRight = new System.Windows.Forms.ToolStripStatusLabel();

            // ---- 二进制 -> ASCII ----
            this.encGrpFiles = new System.Windows.Forms.GroupBox();
            this.encLblInput = new System.Windows.Forms.Label();
            this.encTxtInput = new System.Windows.Forms.TextBox();
            this.encBtnInput = new System.Windows.Forms.Button();
            this.encLblOutput = new System.Windows.Forms.Label();
            this.encTxtOutput = new System.Windows.Forms.TextBox();
            this.encBtnOutput = new System.Windows.Forms.Button();
            this.encGrpOptions = new System.Windows.Forms.GroupBox();
            this.encFlowOptions = new System.Windows.Forms.FlowLayoutPanel();
            this.encLblFormat = new System.Windows.Forms.Label();
            this.encCmbFormat = new System.Windows.Forms.ComboBox();
            this.encChkUpper = new System.Windows.Forms.CheckBox();
            this.encLblSeparator = new System.Windows.Forms.Label();
            this.encCmbSeparator = new System.Windows.Forms.ComboBox();
            this.encLblPerLine = new System.Windows.Forms.Label();
            this.encNumPerLine = new System.Windows.Forms.NumericUpDown();
            this.encChkOffset = new System.Windows.Forms.CheckBox();
            this.encBtnConvert = new System.Windows.Forms.Button();
            this.encBtnCancel = new System.Windows.Forms.Button();
            this.encBtnPreview = new System.Windows.Forms.Button();
            this.encProgress = new System.Windows.Forms.ProgressBar();
            this.encLblPercent = new System.Windows.Forms.Label();
            this.encGrpPreview = new System.Windows.Forms.GroupBox();
            this.encTxtPreview = new System.Windows.Forms.TextBox();

            // ---- ASCII -> 二进制 ----
            this.decGrpFiles = new System.Windows.Forms.GroupBox();
            this.decLblInput = new System.Windows.Forms.Label();
            this.decTxtInput = new System.Windows.Forms.TextBox();
            this.decBtnInput = new System.Windows.Forms.Button();
            this.decLblOutput = new System.Windows.Forms.Label();
            this.decTxtOutput = new System.Windows.Forms.TextBox();
            this.decBtnOutput = new System.Windows.Forms.Button();
            this.decGrpOptions = new System.Windows.Forms.GroupBox();
            this.decFlowOptions = new System.Windows.Forms.FlowLayoutPanel();
            this.decLblFormat = new System.Windows.Forms.Label();
            this.decCmbFormat = new System.Windows.Forms.ComboBox();
            this.decChkSkipOffset = new System.Windows.Forms.CheckBox();
            this.decChkSkipPreview = new System.Windows.Forms.CheckBox();
            this.decChkStrict = new System.Windows.Forms.CheckBox();
            this.decBtnConvert = new System.Windows.Forms.Button();
            this.decBtnCancel = new System.Windows.Forms.Button();
            this.decBtnPreview = new System.Windows.Forms.Button();
            this.decProgress = new System.Windows.Forms.ProgressBar();
            this.decLblPercent = new System.Windows.Forms.Label();
            this.decGrpPreview = new System.Windows.Forms.GroupBox();
            this.decTxtPreview = new System.Windows.Forms.TextBox();

            this.tabControl.SuspendLayout();
            this.tabPageEncode.SuspendLayout();
            this.tabPageDecode.SuspendLayout();
            this.statusStrip.SuspendLayout();
            this.encGrpFiles.SuspendLayout();
            this.encGrpOptions.SuspendLayout();
            this.encFlowOptions.SuspendLayout();
            ((System.ComponentModel.ISupportInitialize)(this.encNumPerLine)).BeginInit();
            this.encGrpPreview.SuspendLayout();
            this.decGrpFiles.SuspendLayout();
            this.decGrpOptions.SuspendLayout();
            this.decFlowOptions.SuspendLayout();
            this.decGrpPreview.SuspendLayout();
            this.SuspendLayout();
            //
            // tabControl
            //
            this.tabControl.Controls.Add(this.tabPageEncode);
            this.tabControl.Controls.Add(this.tabPageDecode);
            this.tabControl.Dock = System.Windows.Forms.DockStyle.Fill;
            this.tabControl.Location = new System.Drawing.Point(0, 0);
            this.tabControl.Name = "tabControl";
            this.tabControl.SelectedIndex = 0;
            this.tabControl.Size = new System.Drawing.Size(744, 500);
            this.tabControl.TabIndex = 0;
            //
            // tabPageEncode
            //
            this.tabPageEncode.Controls.Add(this.encGrpFiles);
            this.tabPageEncode.Controls.Add(this.encGrpOptions);
            this.tabPageEncode.Controls.Add(this.encBtnConvert);
            this.tabPageEncode.Controls.Add(this.encBtnCancel);
            this.tabPageEncode.Controls.Add(this.encBtnPreview);
            this.tabPageEncode.Controls.Add(this.encProgress);
            this.tabPageEncode.Controls.Add(this.encLblPercent);
            this.tabPageEncode.Controls.Add(this.encGrpPreview);
            this.tabPageEncode.Location = new System.Drawing.Point(4, 25);
            this.tabPageEncode.Name = "tabPageEncode";
            this.tabPageEncode.Padding = new System.Windows.Forms.Padding(3);
            this.tabPageEncode.Size = new System.Drawing.Size(736, 471);
            this.tabPageEncode.TabIndex = 0;
            this.tabPageEncode.Text = "功能1：二进制 → ASCII";
            this.tabPageEncode.UseVisualStyleBackColor = true;
            //
            // encGrpFiles
            //
            this.encGrpFiles.Anchor = ((System.Windows.Forms.AnchorStyles)(((System.Windows.Forms.AnchorStyles.Top | System.Windows.Forms.AnchorStyles.Left) | System.Windows.Forms.AnchorStyles.Right)));
            this.encGrpFiles.Controls.Add(this.encLblInput);
            this.encGrpFiles.Controls.Add(this.encTxtInput);
            this.encGrpFiles.Controls.Add(this.encBtnInput);
            this.encGrpFiles.Controls.Add(this.encLblOutput);
            this.encGrpFiles.Controls.Add(this.encTxtOutput);
            this.encGrpFiles.Controls.Add(this.encBtnOutput);
            this.encGrpFiles.Location = new System.Drawing.Point(10, 8);
            this.encGrpFiles.Name = "encGrpFiles";
            this.encGrpFiles.Size = new System.Drawing.Size(716, 92);
            this.encGrpFiles.TabIndex = 0;
            this.encGrpFiles.TabStop = false;
            this.encGrpFiles.Text = "文件";
            //
            // encLblInput
            //
            this.encLblInput.AutoSize = true;
            this.encLblInput.Location = new System.Drawing.Point(12, 28);
            this.encLblInput.Name = "encLblInput";
            this.encLblInput.Size = new System.Drawing.Size(97, 17);
            this.encLblInput.TabIndex = 0;
            this.encLblInput.Text = "输入二进制文件：";
            //
            // encTxtInput
            //
            this.encTxtInput.Anchor = ((System.Windows.Forms.AnchorStyles)(((System.Windows.Forms.AnchorStyles.Top | System.Windows.Forms.AnchorStyles.Left) | System.Windows.Forms.AnchorStyles.Right)));
            this.encTxtInput.Location = new System.Drawing.Point(115, 25);
            this.encTxtInput.Name = "encTxtInput";
            this.encTxtInput.Size = new System.Drawing.Size(505, 23);
            this.encTxtInput.TabIndex = 1;
            //
            // encBtnInput
            //
            this.encBtnInput.Anchor = ((System.Windows.Forms.AnchorStyles)((System.Windows.Forms.AnchorStyles.Top | System.Windows.Forms.AnchorStyles.Right)));
            this.encBtnInput.Location = new System.Drawing.Point(628, 24);
            this.encBtnInput.Name = "encBtnInput";
            this.encBtnInput.Size = new System.Drawing.Size(76, 25);
            this.encBtnInput.TabIndex = 2;
            this.encBtnInput.Text = "浏览...";
            this.encBtnInput.UseVisualStyleBackColor = true;
            //
            // encLblOutput
            //
            this.encLblOutput.AutoSize = true;
            this.encLblOutput.Location = new System.Drawing.Point(12, 60);
            this.encLblOutput.Name = "encLblOutput";
            this.encLblOutput.Size = new System.Drawing.Size(97, 17);
            this.encLblOutput.TabIndex = 3;
            this.encLblOutput.Text = "输出 ASCII 文件：";
            //
            // encTxtOutput
            //
            this.encTxtOutput.Anchor = ((System.Windows.Forms.AnchorStyles)(((System.Windows.Forms.AnchorStyles.Top | System.Windows.Forms.AnchorStyles.Left) | System.Windows.Forms.AnchorStyles.Right)));
            this.encTxtOutput.Location = new System.Drawing.Point(115, 57);
            this.encTxtOutput.Name = "encTxtOutput";
            this.encTxtOutput.Size = new System.Drawing.Size(505, 23);
            this.encTxtOutput.TabIndex = 4;
            //
            // encBtnOutput
            //
            this.encBtnOutput.Anchor = ((System.Windows.Forms.AnchorStyles)((System.Windows.Forms.AnchorStyles.Top | System.Windows.Forms.AnchorStyles.Right)));
            this.encBtnOutput.Location = new System.Drawing.Point(628, 56);
            this.encBtnOutput.Name = "encBtnOutput";
            this.encBtnOutput.Size = new System.Drawing.Size(76, 25);
            this.encBtnOutput.TabIndex = 5;
            this.encBtnOutput.Text = "浏览...";
            //
            // encGrpOptions
            //
            this.encGrpOptions.Anchor = ((System.Windows.Forms.AnchorStyles)(((System.Windows.Forms.AnchorStyles.Top | System.Windows.Forms.AnchorStyles.Left) | System.Windows.Forms.AnchorStyles.Right)));
            this.encGrpOptions.Controls.Add(this.encFlowOptions);
            this.encGrpOptions.Location = new System.Drawing.Point(10, 106);
            this.encGrpOptions.Name = "encGrpOptions";
            this.encGrpOptions.Size = new System.Drawing.Size(716, 60);
            this.encGrpOptions.TabIndex = 1;
            this.encGrpOptions.TabStop = false;
            this.encGrpOptions.Text = "格式选项";
            //
            // encFlowOptions
            //
            this.encFlowOptions.Controls.Add(this.encLblFormat);
            this.encFlowOptions.Controls.Add(this.encCmbFormat);
            this.encFlowOptions.Controls.Add(this.encChkUpper);
            this.encFlowOptions.Controls.Add(this.encLblSeparator);
            this.encFlowOptions.Controls.Add(this.encCmbSeparator);
            this.encFlowOptions.Controls.Add(this.encLblPerLine);
            this.encFlowOptions.Controls.Add(this.encNumPerLine);
            this.encFlowOptions.Controls.Add(this.encChkOffset);
            this.encFlowOptions.Dock = System.Windows.Forms.DockStyle.Fill;
            this.encFlowOptions.Location = new System.Drawing.Point(3, 19);
            this.encFlowOptions.Name = "encFlowOptions";
            this.encFlowOptions.Padding = new System.Windows.Forms.Padding(6, 4, 6, 4);
            this.encFlowOptions.Size = new System.Drawing.Size(710, 38);
            this.encFlowOptions.TabIndex = 0;
            this.encFlowOptions.WrapContents = true;
            //
            // encLblFormat
            //
            this.encLblFormat.AutoSize = true;
            this.encLblFormat.Margin = new System.Windows.Forms.Padding(3, 9, 0, 3);
            this.encLblFormat.Name = "encLblFormat";
            this.encLblFormat.Size = new System.Drawing.Size(44, 17);
            this.encLblFormat.TabIndex = 0;
            this.encLblFormat.Text = "格式：";
            //
            // encCmbFormat
            //
            this.encCmbFormat.DropDownStyle = System.Windows.Forms.ComboBoxStyle.DropDownList;
            this.encCmbFormat.Margin = new System.Windows.Forms.Padding(3, 5, 12, 5);
            this.encCmbFormat.Name = "encCmbFormat";
            this.encCmbFormat.Size = new System.Drawing.Size(110, 25);
            this.encCmbFormat.TabIndex = 1;
            //
            // encChkUpper
            //
            this.encChkUpper.AutoSize = true;
            this.encChkUpper.Checked = true;
            this.encChkUpper.CheckState = System.Windows.Forms.CheckState.Checked;
            this.encChkUpper.Margin = new System.Windows.Forms.Padding(3, 8, 12, 3);
            this.encChkUpper.Name = "encChkUpper";
            this.encChkUpper.Size = new System.Drawing.Size(96, 21);
            this.encChkUpper.TabIndex = 2;
            this.encChkUpper.Text = "十六进制大写";
            //
            // encLblSeparator
            //
            this.encLblSeparator.AutoSize = true;
            this.encLblSeparator.Margin = new System.Windows.Forms.Padding(3, 9, 0, 3);
            this.encLblSeparator.Name = "encLblSeparator";
            this.encLblSeparator.Size = new System.Drawing.Size(56, 17);
            this.encLblSeparator.TabIndex = 3;
            this.encLblSeparator.Text = "分隔符：";
            //
            // encCmbSeparator
            //
            this.encCmbSeparator.DropDownStyle = System.Windows.Forms.ComboBoxStyle.DropDownList;
            this.encCmbSeparator.Margin = new System.Windows.Forms.Padding(3, 5, 12, 5);
            this.encCmbSeparator.Name = "encCmbSeparator";
            this.encCmbSeparator.Size = new System.Drawing.Size(86, 25);
            this.encCmbSeparator.TabIndex = 4;
            //
            // encLblPerLine
            //
            this.encLblPerLine.AutoSize = true;
            this.encLblPerLine.Margin = new System.Windows.Forms.Padding(3, 9, 0, 3);
            this.encLblPerLine.Name = "encLblPerLine";
            this.encLblPerLine.Size = new System.Drawing.Size(80, 17);
            this.encLblPerLine.TabIndex = 5;
            this.encLblPerLine.Text = "每行字节数：";
            //
            // encNumPerLine
            //
            this.encNumPerLine.Margin = new System.Windows.Forms.Padding(3, 5, 12, 5);
            this.encNumPerLine.Maximum = new decimal(new int[] { 4096, 0, 0, 0 });
            this.encNumPerLine.Minimum = new decimal(new int[] { 1, 0, 0, 0 });
            this.encNumPerLine.Name = "encNumPerLine";
            this.encNumPerLine.Size = new System.Drawing.Size(70, 23);
            this.encNumPerLine.TabIndex = 6;
            this.encNumPerLine.Value = new decimal(new int[] { 16, 0, 0, 0 });
            //
            // encChkOffset
            //
            this.encChkOffset.AutoSize = true;
            this.encChkOffset.Margin = new System.Windows.Forms.Padding(3, 8, 3, 3);
            this.encChkOffset.Name = "encChkOffset";
            this.encChkOffset.Size = new System.Drawing.Size(87, 21);
            this.encChkOffset.TabIndex = 7;
            this.encChkOffset.Text = "输出偏移列";
            //
            // encBtnConvert
            //
            this.encBtnConvert.Location = new System.Drawing.Point(10, 174);
            this.encBtnConvert.Name = "encBtnConvert";
            this.encBtnConvert.Size = new System.Drawing.Size(110, 30);
            this.encBtnConvert.TabIndex = 2;
            this.encBtnConvert.Text = "开始转换";
            this.encBtnConvert.UseVisualStyleBackColor = true;
            //
            // encBtnCancel
            //
            this.encBtnCancel.Enabled = false;
            this.encBtnCancel.Location = new System.Drawing.Point(126, 174);
            this.encBtnCancel.Name = "encBtnCancel";
            this.encBtnCancel.Size = new System.Drawing.Size(76, 30);
            this.encBtnCancel.TabIndex = 3;
            this.encBtnCancel.Text = "取消";
            //
            // encBtnPreview
            //
            this.encBtnPreview.Location = new System.Drawing.Point(208, 174);
            this.encBtnPreview.Name = "encBtnPreview";
            this.encBtnPreview.Size = new System.Drawing.Size(90, 30);
            this.encBtnPreview.TabIndex = 4;
            this.encBtnPreview.Text = "刷新预览";
            //
            // encProgress
            //
            this.encProgress.Anchor = ((System.Windows.Forms.AnchorStyles)(((System.Windows.Forms.AnchorStyles.Top | System.Windows.Forms.AnchorStyles.Left) | System.Windows.Forms.AnchorStyles.Right)));
            this.encProgress.Location = new System.Drawing.Point(306, 178);
            this.encProgress.Name = "encProgress";
            this.encProgress.Size = new System.Drawing.Size(360, 22);
            this.encProgress.TabIndex = 5;
            //
            // encLblPercent
            //
            this.encLblPercent.Anchor = ((System.Windows.Forms.AnchorStyles)((System.Windows.Forms.AnchorStyles.Top | System.Windows.Forms.AnchorStyles.Right)));
            this.encLblPercent.Location = new System.Drawing.Point(672, 181);
            this.encLblPercent.Name = "encLblPercent";
            this.encLblPercent.Size = new System.Drawing.Size(54, 17);
            this.encLblPercent.TabIndex = 6;
            this.encLblPercent.Text = "0%";
            this.encLblPercent.TextAlign = System.Drawing.ContentAlignment.MiddleRight;
            //
            // encGrpPreview
            //
            this.encGrpPreview.Anchor = ((System.Windows.Forms.AnchorStyles)((((System.Windows.Forms.AnchorStyles.Top | System.Windows.Forms.AnchorStyles.Bottom) | System.Windows.Forms.AnchorStyles.Left) | System.Windows.Forms.AnchorStyles.Right)));
            this.encGrpPreview.Controls.Add(this.encTxtPreview);
            this.encGrpPreview.Location = new System.Drawing.Point(10, 212);
            this.encGrpPreview.Name = "encGrpPreview";
            this.encGrpPreview.Size = new System.Drawing.Size(716, 249);
            this.encGrpPreview.TabIndex = 7;
            this.encGrpPreview.TabStop = false;
            this.encGrpPreview.Text = "输出预览（前 512 字节）";
            //
            // encTxtPreview
            //
            this.encTxtPreview.Anchor = ((System.Windows.Forms.AnchorStyles)((((System.Windows.Forms.AnchorStyles.Top | System.Windows.Forms.AnchorStyles.Bottom) | System.Windows.Forms.AnchorStyles.Left) | System.Windows.Forms.AnchorStyles.Right)));
            this.encTxtPreview.BackColor = System.Drawing.SystemColors.Window;
            this.encTxtPreview.Font = new System.Drawing.Font("Consolas", 9F);
            this.encTxtPreview.Location = new System.Drawing.Point(10, 22);
            this.encTxtPreview.Multiline = true;
            this.encTxtPreview.Name = "encTxtPreview";
            this.encTxtPreview.ReadOnly = true;
            this.encTxtPreview.ScrollBars = System.Windows.Forms.ScrollBars.Both;
            this.encTxtPreview.Size = new System.Drawing.Size(696, 217);
            this.encTxtPreview.TabIndex = 0;
            this.encTxtPreview.WordWrap = false;
            //
            // tabPageDecode
            //
            this.tabPageDecode.Controls.Add(this.decGrpFiles);
            this.tabPageDecode.Controls.Add(this.decGrpOptions);
            this.tabPageDecode.Controls.Add(this.decBtnConvert);
            this.tabPageDecode.Controls.Add(this.decBtnCancel);
            this.tabPageDecode.Controls.Add(this.decBtnPreview);
            this.tabPageDecode.Controls.Add(this.decProgress);
            this.tabPageDecode.Controls.Add(this.decLblPercent);
            this.tabPageDecode.Controls.Add(this.decGrpPreview);
            this.tabPageDecode.Location = new System.Drawing.Point(4, 25);
            this.tabPageDecode.Name = "tabPageDecode";
            this.tabPageDecode.Padding = new System.Windows.Forms.Padding(3);
            this.tabPageDecode.Size = new System.Drawing.Size(736, 471);
            this.tabPageDecode.TabIndex = 1;
            this.tabPageDecode.Text = "功能2：ASCII → 二进制";
            this.tabPageDecode.UseVisualStyleBackColor = true;
            //
            // decGrpFiles
            //
            this.decGrpFiles.Anchor = ((System.Windows.Forms.AnchorStyles)(((System.Windows.Forms.AnchorStyles.Top | System.Windows.Forms.AnchorStyles.Left) | System.Windows.Forms.AnchorStyles.Right)));
            this.decGrpFiles.Controls.Add(this.decLblInput);
            this.decGrpFiles.Controls.Add(this.decTxtInput);
            this.decGrpFiles.Controls.Add(this.decBtnInput);
            this.decGrpFiles.Controls.Add(this.decLblOutput);
            this.decGrpFiles.Controls.Add(this.decTxtOutput);
            this.decGrpFiles.Controls.Add(this.decBtnOutput);
            this.decGrpFiles.Location = new System.Drawing.Point(10, 8);
            this.decGrpFiles.Name = "decGrpFiles";
            this.decGrpFiles.Size = new System.Drawing.Size(716, 92);
            this.decGrpFiles.TabIndex = 0;
            this.decGrpFiles.TabStop = false;
            this.decGrpFiles.Text = "文件";
            //
            // decLblInput
            //
            this.decLblInput.AutoSize = true;
            this.decLblInput.Location = new System.Drawing.Point(12, 28);
            this.decLblInput.Name = "decLblInput";
            this.decLblInput.Size = new System.Drawing.Size(97, 17);
            this.decLblInput.TabIndex = 0;
            this.decLblInput.Text = "输入 ASCII 文件：";
            //
            // decTxtInput
            //
            this.decTxtInput.Anchor = ((System.Windows.Forms.AnchorStyles)(((System.Windows.Forms.AnchorStyles.Top | System.Windows.Forms.AnchorStyles.Left) | System.Windows.Forms.AnchorStyles.Right)));
            this.decTxtInput.Location = new System.Drawing.Point(115, 25);
            this.decTxtInput.Name = "decTxtInput";
            this.decTxtInput.Size = new System.Drawing.Size(505, 23);
            this.decTxtInput.TabIndex = 1;
            //
            // decBtnInput
            //
            this.decBtnInput.Anchor = ((System.Windows.Forms.AnchorStyles)((System.Windows.Forms.AnchorStyles.Top | System.Windows.Forms.AnchorStyles.Right)));
            this.decBtnInput.Location = new System.Drawing.Point(628, 24);
            this.decBtnInput.Name = "decBtnInput";
            this.decBtnInput.Size = new System.Drawing.Size(76, 25);
            this.decBtnInput.TabIndex = 2;
            this.decBtnInput.Text = "浏览...";
            //
            // decLblOutput
            //
            this.decLblOutput.AutoSize = true;
            this.decLblOutput.Location = new System.Drawing.Point(12, 60);
            this.decLblOutput.Name = "decLblOutput";
            this.decLblOutput.Size = new System.Drawing.Size(97, 17);
            this.decLblOutput.TabIndex = 3;
            this.decLblOutput.Text = "输出二进制文件：";
            //
            // decTxtOutput
            //
            this.decTxtOutput.Anchor = ((System.Windows.Forms.AnchorStyles)(((System.Windows.Forms.AnchorStyles.Top | System.Windows.Forms.AnchorStyles.Left) | System.Windows.Forms.AnchorStyles.Right)));
            this.decTxtOutput.Location = new System.Drawing.Point(115, 57);
            this.decTxtOutput.Name = "decTxtOutput";
            this.decTxtOutput.Size = new System.Drawing.Size(505, 23);
            this.decTxtOutput.TabIndex = 4;
            //
            // decBtnOutput
            //
            this.decBtnOutput.Anchor = ((System.Windows.Forms.AnchorStyles)((System.Windows.Forms.AnchorStyles.Top | System.Windows.Forms.AnchorStyles.Right)));
            this.decBtnOutput.Location = new System.Drawing.Point(628, 56);
            this.decBtnOutput.Name = "decBtnOutput";
            this.decBtnOutput.Size = new System.Drawing.Size(76, 25);
            this.decBtnOutput.TabIndex = 5;
            this.decBtnOutput.Text = "浏览...";
            //
            // decGrpOptions
            //
            this.decGrpOptions.Anchor = ((System.Windows.Forms.AnchorStyles)(((System.Windows.Forms.AnchorStyles.Top | System.Windows.Forms.AnchorStyles.Left) | System.Windows.Forms.AnchorStyles.Right)));
            this.decGrpOptions.Controls.Add(this.decFlowOptions);
            this.decGrpOptions.Location = new System.Drawing.Point(10, 106);
            this.decGrpOptions.Name = "decGrpOptions";
            this.decGrpOptions.Size = new System.Drawing.Size(716, 60);
            this.decGrpOptions.TabIndex = 1;
            this.decGrpOptions.TabStop = false;
            this.decGrpOptions.Text = "格式选项";
            //
            // decFlowOptions
            //
            this.decFlowOptions.Controls.Add(this.decLblFormat);
            this.decFlowOptions.Controls.Add(this.decCmbFormat);
            this.decFlowOptions.Controls.Add(this.decChkSkipOffset);
            this.decFlowOptions.Controls.Add(this.decChkSkipPreview);
            this.decFlowOptions.Controls.Add(this.decChkStrict);
            this.decFlowOptions.Dock = System.Windows.Forms.DockStyle.Fill;
            this.decFlowOptions.Location = new System.Drawing.Point(3, 19);
            this.decFlowOptions.Name = "decFlowOptions";
            this.decFlowOptions.Padding = new System.Windows.Forms.Padding(6, 4, 6, 4);
            this.decFlowOptions.Size = new System.Drawing.Size(710, 38);
            this.decFlowOptions.TabIndex = 0;
            this.decFlowOptions.WrapContents = true;
            //
            // decLblFormat
            //
            this.decLblFormat.AutoSize = true;
            this.decLblFormat.Margin = new System.Windows.Forms.Padding(3, 9, 0, 3);
            this.decLblFormat.Name = "decLblFormat";
            this.decLblFormat.Size = new System.Drawing.Size(44, 17);
            this.decLblFormat.TabIndex = 0;
            this.decLblFormat.Text = "格式：";
            //
            // decCmbFormat
            //
            this.decCmbFormat.DropDownStyle = System.Windows.Forms.ComboBoxStyle.DropDownList;
            this.decCmbFormat.Margin = new System.Windows.Forms.Padding(3, 5, 12, 5);
            this.decCmbFormat.Name = "decCmbFormat";
            this.decCmbFormat.Size = new System.Drawing.Size(110, 25);
            this.decCmbFormat.TabIndex = 1;
            //
            // decChkSkipOffset
            //
            this.decChkSkipOffset.AutoSize = true;
            this.decChkSkipOffset.Checked = true;
            this.decChkSkipOffset.CheckState = System.Windows.Forms.CheckState.Checked;
            this.decChkSkipOffset.Margin = new System.Windows.Forms.Padding(3, 8, 12, 3);
            this.decChkSkipOffset.Name = "decChkSkipOffset";
            this.decChkSkipOffset.Size = new System.Drawing.Size(123, 21);
            this.decChkSkipOffset.TabIndex = 2;
            this.decChkSkipOffset.Text = "忽略行首偏移列";
            //
            // decChkSkipPreview
            //
            this.decChkSkipPreview.AutoSize = true;
            this.decChkSkipPreview.Checked = true;
            this.decChkSkipPreview.CheckState = System.Windows.Forms.CheckState.Checked;
            this.decChkSkipPreview.Margin = new System.Windows.Forms.Padding(3, 8, 12, 3);
            this.decChkSkipPreview.Name = "decChkSkipPreview";
            this.decChkSkipPreview.Size = new System.Drawing.Size(147, 21);
            this.decChkSkipPreview.TabIndex = 3;
            this.decChkSkipPreview.Text = "忽略 '|' 后的预览列";
            //
            // decChkStrict
            //
            this.decChkStrict.AutoSize = true;
            this.decChkStrict.Checked = true;
            this.decChkStrict.CheckState = System.Windows.Forms.CheckState.Checked;
            this.decChkStrict.Margin = new System.Windows.Forms.Padding(3, 8, 3, 3);
            this.decChkStrict.Name = "decChkStrict";
            this.decChkStrict.Size = new System.Drawing.Size(171, 21);
            this.decChkStrict.TabIndex = 4;
            this.decChkStrict.Text = "严格校验（奇数位报错）";
            //
            // decBtnConvert
            //
            this.decBtnConvert.Location = new System.Drawing.Point(10, 174);
            this.decBtnConvert.Name = "decBtnConvert";
            this.decBtnConvert.Size = new System.Drawing.Size(110, 30);
            this.decBtnConvert.TabIndex = 2;
            this.decBtnConvert.Text = "开始转换";
            this.decBtnConvert.UseVisualStyleBackColor = true;
            //
            // decBtnCancel
            //
            this.decBtnCancel.Enabled = false;
            this.decBtnCancel.Location = new System.Drawing.Point(126, 174);
            this.decBtnCancel.Name = "decBtnCancel";
            this.decBtnCancel.Size = new System.Drawing.Size(76, 30);
            this.decBtnCancel.TabIndex = 3;
            this.decBtnCancel.Text = "取消";
            //
            // decBtnPreview
            //
            this.decBtnPreview.Location = new System.Drawing.Point(208, 174);
            this.decBtnPreview.Name = "decBtnPreview";
            this.decBtnPreview.Size = new System.Drawing.Size(90, 30);
            this.decBtnPreview.TabIndex = 4;
            this.decBtnPreview.Text = "刷新预览";
            //
            // decProgress
            //
            this.decProgress.Anchor = ((System.Windows.Forms.AnchorStyles)(((System.Windows.Forms.AnchorStyles.Top | System.Windows.Forms.AnchorStyles.Left) | System.Windows.Forms.AnchorStyles.Right)));
            this.decProgress.Location = new System.Drawing.Point(306, 178);
            this.decProgress.Name = "decProgress";
            this.decProgress.Size = new System.Drawing.Size(360, 22);
            this.decProgress.TabIndex = 5;
            //
            // decLblPercent
            //
            this.decLblPercent.Anchor = ((System.Windows.Forms.AnchorStyles)((System.Windows.Forms.AnchorStyles.Top | System.Windows.Forms.AnchorStyles.Right)));
            this.decLblPercent.Location = new System.Drawing.Point(672, 181);
            this.decLblPercent.Name = "decLblPercent";
            this.decLblPercent.Size = new System.Drawing.Size(54, 17);
            this.decLblPercent.TabIndex = 6;
            this.decLblPercent.Text = "0%";
            this.decLblPercent.TextAlign = System.Drawing.ContentAlignment.MiddleRight;
            //
            // decGrpPreview
            //
            this.decGrpPreview.Anchor = ((System.Windows.Forms.AnchorStyles)((((System.Windows.Forms.AnchorStyles.Top | System.Windows.Forms.AnchorStyles.Bottom) | System.Windows.Forms.AnchorStyles.Left) | System.Windows.Forms.AnchorStyles.Right)));
            this.decGrpPreview.Controls.Add(this.decTxtPreview);
            this.decGrpPreview.Location = new System.Drawing.Point(10, 212);
            this.decGrpPreview.Name = "decGrpPreview";
            this.decGrpPreview.Size = new System.Drawing.Size(716, 249);
            this.decGrpPreview.TabIndex = 7;
            this.decGrpPreview.TabStop = false;
            this.decGrpPreview.Text = "输出预览（前 512 字节）";
            //
            // decTxtPreview
            //
            this.decTxtPreview.Anchor = ((System.Windows.Forms.AnchorStyles)((((System.Windows.Forms.AnchorStyles.Top | System.Windows.Forms.AnchorStyles.Bottom) | System.Windows.Forms.AnchorStyles.Left) | System.Windows.Forms.AnchorStyles.Right)));
            this.decTxtPreview.BackColor = System.Drawing.SystemColors.Window;
            this.decTxtPreview.Font = new System.Drawing.Font("Consolas", 9F);
            this.decTxtPreview.Location = new System.Drawing.Point(10, 22);
            this.decTxtPreview.Multiline = true;
            this.decTxtPreview.Name = "decTxtPreview";
            this.decTxtPreview.ReadOnly = true;
            this.decTxtPreview.ScrollBars = System.Windows.Forms.ScrollBars.Both;
            this.decTxtPreview.Size = new System.Drawing.Size(696, 217);
            this.decTxtPreview.TabIndex = 0;
            this.decTxtPreview.WordWrap = false;
            //
            // statusStrip
            //
            this.statusStrip.Items.AddRange(new System.Windows.Forms.ToolStripItem[] { this.lblStatus, this.lblStatusRight });
            this.statusStrip.Location = new System.Drawing.Point(0, 500);
            this.statusStrip.Name = "statusStrip";
            this.statusStrip.Size = new System.Drawing.Size(744, 22);
            this.statusStrip.TabIndex = 1;
            //
            // lblStatus
            //
            this.lblStatus.Name = "lblStatus";
            this.lblStatus.Size = new System.Drawing.Size(56, 17);
            this.lblStatus.Text = "就绪";
            //
            // lblStatusRight
            //
            this.lblStatusRight.Name = "lblStatusRight";
            this.lblStatusRight.Size = new System.Drawing.Size(0, 17);
            this.lblStatusRight.Spring = true;
            this.lblStatusRight.TextAlign = System.Drawing.ContentAlignment.MiddleRight;
            //
            // MainForm
            //
            this.AutoScaleDimensions = new System.Drawing.SizeF(7F, 17F);
            this.AutoScaleMode = System.Windows.Forms.AutoScaleMode.Font;
            this.ClientSize = new System.Drawing.Size(800, 540);
            this.Controls.Add(this.tabControl);
            this.Controls.Add(this.statusStrip);
            this.MinimumSize = new System.Drawing.Size(700, 440);
            this.Name = "MainForm";
            this.StartPosition = System.Windows.Forms.FormStartPosition.CenterScreen;
            this.Text = "二进制 / ASCII 文件互转工具";
            this.tabControl.ResumeLayout(false);
            this.tabPageEncode.ResumeLayout(false);
            this.tabPageDecode.ResumeLayout(false);
            this.statusStrip.ResumeLayout(false);
            this.statusStrip.PerformLayout();
            this.encGrpFiles.ResumeLayout(false);
            this.encGrpFiles.PerformLayout();
            this.encGrpOptions.ResumeLayout(false);
            this.encFlowOptions.ResumeLayout(false);
            this.encFlowOptions.PerformLayout();
            ((System.ComponentModel.ISupportInitialize)(this.encNumPerLine)).EndInit();
            this.encGrpPreview.ResumeLayout(false);
            this.encGrpPreview.PerformLayout();
            this.decGrpFiles.ResumeLayout(false);
            this.decGrpFiles.PerformLayout();
            this.decGrpOptions.ResumeLayout(false);
            this.decFlowOptions.ResumeLayout(false);
            this.decFlowOptions.PerformLayout();
            this.decGrpPreview.ResumeLayout(false);
            this.decGrpPreview.PerformLayout();
            this.ResumeLayout(false);
            this.PerformLayout();
        }

        #endregion

        private System.Windows.Forms.TabControl tabControl;
        private System.Windows.Forms.TabPage tabPageEncode;
        private System.Windows.Forms.TabPage tabPageDecode;
        private System.Windows.Forms.StatusStrip statusStrip;
        private System.Windows.Forms.ToolStripStatusLabel lblStatus;
        private System.Windows.Forms.ToolStripStatusLabel lblStatusRight;

        private System.Windows.Forms.GroupBox encGrpFiles;
        private System.Windows.Forms.Label encLblInput;
        private System.Windows.Forms.TextBox encTxtInput;
        private System.Windows.Forms.Button encBtnInput;
        private System.Windows.Forms.Label encLblOutput;
        private System.Windows.Forms.TextBox encTxtOutput;
        private System.Windows.Forms.Button encBtnOutput;
        private System.Windows.Forms.GroupBox encGrpOptions;
        private System.Windows.Forms.FlowLayoutPanel encFlowOptions;
        private System.Windows.Forms.Label encLblFormat;
        private System.Windows.Forms.ComboBox encCmbFormat;
        private System.Windows.Forms.CheckBox encChkUpper;
        private System.Windows.Forms.Label encLblSeparator;
        private System.Windows.Forms.ComboBox encCmbSeparator;
        private System.Windows.Forms.Label encLblPerLine;
        private System.Windows.Forms.NumericUpDown encNumPerLine;
        private System.Windows.Forms.CheckBox encChkOffset;
        private System.Windows.Forms.Button encBtnConvert;
        private System.Windows.Forms.Button encBtnCancel;
        private System.Windows.Forms.Button encBtnPreview;
        private System.Windows.Forms.ProgressBar encProgress;
        private System.Windows.Forms.Label encLblPercent;
        private System.Windows.Forms.GroupBox encGrpPreview;
        private System.Windows.Forms.TextBox encTxtPreview;

        private System.Windows.Forms.GroupBox decGrpFiles;
        private System.Windows.Forms.Label decLblInput;
        private System.Windows.Forms.TextBox decTxtInput;
        private System.Windows.Forms.Button decBtnInput;
        private System.Windows.Forms.Label decLblOutput;
        private System.Windows.Forms.TextBox decTxtOutput;
        private System.Windows.Forms.Button decBtnOutput;
        private System.Windows.Forms.GroupBox decGrpOptions;
        private System.Windows.Forms.FlowLayoutPanel decFlowOptions;
        private System.Windows.Forms.Label decLblFormat;
        private System.Windows.Forms.ComboBox decCmbFormat;
        private System.Windows.Forms.CheckBox decChkSkipOffset;
        private System.Windows.Forms.CheckBox decChkSkipPreview;
        private System.Windows.Forms.CheckBox decChkStrict;
        private System.Windows.Forms.Button decBtnConvert;
        private System.Windows.Forms.Button decBtnCancel;
        private System.Windows.Forms.Button decBtnPreview;
        private System.Windows.Forms.ProgressBar decProgress;
        private System.Windows.Forms.Label decLblPercent;
        private System.Windows.Forms.GroupBox decGrpPreview;
        private System.Windows.Forms.TextBox decTxtPreview;
    }
}
