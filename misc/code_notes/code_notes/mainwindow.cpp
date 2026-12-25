#include "mainwindow.h"
#include "ui_mainwindow.h"
#include <QApplication>
#include <QMouseEvent>
#include <QFocusEvent>
#include <QKeyEvent>
#include <QSettings>
#include <QDir>
#include <QMessageBox>

// CustomTextEdit类实现
CustomTextEdit::CustomTextEdit(QWidget *parent)
    : QTextEdit(parent),
      m_isEditing(false)
{
    // 默认设置为只读
    setReadOnly(true);
    // 设置最小高度
    setMinimumHeight(100);
    // 设置大小策略，允许垂直扩展
    setSizePolicy(QSizePolicy::Expanding, QSizePolicy::MinimumExpanding);
    // 禁用文本编辑内部的滚动条
    setVerticalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    // 设置边框样式
    setStyleSheet("border: 1px solid #ccc; padding: 5px;");
}

CustomTextEdit::~CustomTextEdit()
{
}

void CustomTextEdit::setOriginalText(const QString &text)
{
    m_originalText = text;
    // 如果不是编辑模式，使用Markdown渲染显示
    if (!m_isEditing) {
        setMarkdown(text);
    }
}

QString CustomTextEdit::originalText() const
{
    return m_originalText;
}

void CustomTextEdit::enterEditMode()
{
    if (!m_isEditing) {
        m_isEditing = true;
        setReadOnly(false);
        // 显示原始文本
        setPlainText(m_originalText);
        // 选中所有文本
        selectAll();
        // 获取焦点
        setFocus();
        // 改变边框样式，表示处于编辑模式
        setStyleSheet("border: 2px solid #0078d7; padding: 5px;");
    }
}

void CustomTextEdit::exitEditMode(bool saveChanges)
{
    if (m_isEditing) {
        m_isEditing = false;
        setReadOnly(true);
        
        if (saveChanges) {
            // 更新原始文本
            m_originalText = toPlainText();
        }
        // 使用Markdown渲染显示
        setMarkdown(m_originalText);
        // 恢复边框样式
        setStyleSheet("border: 1px solid #ccc; padding: 5px;");
        // 调整高度以适应内容
        //resizeEvent(nullptr);
        // 发送编辑完成信号
        emit editingFinished();
    }
}

bool CustomTextEdit::isInEditMode() const
{
    return m_isEditing;
}

void CustomTextEdit::mouseDoubleClickEvent(QMouseEvent *event)
{
    // 双击进入编辑模式
    enterEditMode();
    QTextEdit::mouseDoubleClickEvent(event);
}

void CustomTextEdit::resizeEvent(QResizeEvent *event)
{
    QTextEdit::resizeEvent(event);
    
    // 如果不在编辑模式，调整高度以适应内容
    if (!m_isEditing) {
        QTextDocument *doc = document();
        int docHeight = doc->size().height();
        // 确保高度不小于最小高度
        int newHeight = qMax(docHeight + 10, minimumHeight());
        setFixedHeight(newHeight);
    }
}

void CustomTextEdit::focusOutEvent(QFocusEvent *event)
{
    // 失去焦点时退出编辑模式，保存修改
    if (m_isEditing) {
        exitEditMode(true); // 传递true表示保存修改
    }
    QTextEdit::focusOutEvent(event);
}

void CustomTextEdit::keyPressEvent(QKeyEvent *event)
{
    // 按下ESC键退出编辑模式，不保存修改
    if (event->key() == Qt::Key_Escape) {
        exitEditMode(false); // 传递false表示不保存修改
        return;
    }
    // 按下Enter键（不按Shift）退出编辑模式，保存修改
    else if (event->key() == Qt::Key_Return && !event->modifiers().testFlag(Qt::ShiftModifier)) {
        exitEditMode(true); // 传递true表示保存修改
        return;
    }
    QTextEdit::keyPressEvent(event);
}

// MainWindow类实现
MainWindow::MainWindow(QWidget *parent)
    : QMainWindow(parent)
    , ui(new Ui::MainWindow)
{
    ui->setupUi(this);
    
    // 设置窗口标题
    setWindowTitle("代码笔记工具");

    // 添加菜单栏
    QMenuBar *menuBar = this->menuBar();
    QMenu *fileMenu = menuBar->addMenu("文件");

    QAction *parseFileAction = fileMenu->addAction("解析文件");
    parseFileAction->setShortcut(QKeySequence("Ctrl+O"));
    parseFileAction->setStatusTip("使用Ctrl+O快捷键快速打开文件");
    connect(parseFileAction, &QAction::triggered, this, &MainWindow::parseFile);
    
    // 添加保存文件菜单项
    QAction *saveFileAction = fileMenu->addAction("保存文件");
    saveFileAction->setShortcut(QKeySequence("Ctrl+S"));
    saveFileAction->setStatusTip("使用Ctrl+S快捷键保存文件");
    connect(saveFileAction, &QAction::triggered, this, &MainWindow::saveFile);

    QAction *insertBlockAction = fileMenu->addAction("插入段");
    insertBlockAction->setShortcut(QKeySequence("Ctrl+Alt+A"));
    insertBlockAction->setStatusTip("使用Ctrl+Alt+A快捷键在最后插入段");
    connect(insertBlockAction, &QAction::triggered, this, &MainWindow::insertBlock);

    QAction *deleteBlockAction = fileMenu->addAction("删除段");
    deleteBlockAction->setShortcut(QKeySequence("Ctrl+Alt+D"));
    deleteBlockAction->setStatusTip("使用Ctrl+Alt+D快捷键删除最后一段");
    connect(deleteBlockAction, &QAction::triggered, this, &MainWindow::deleteBlock);

    // 创建退出程序菜单项
    QAction *exitAction = fileMenu->addAction("退出程序"); // 修改菜单项显示文本
    exitAction->setShortcut(QKeySequence("Ctrl+Q"));      // 修改快捷键为Ctrl+Q
    exitAction->setStatusTip("使用Ctrl+Q快捷键退出程序"); // 更新状态提示
    connect(exitAction, &QAction::triggered, qApp, &QApplication::quit); // 连接到退出函数

    // 启用状态栏
    this->statusBar()->show();
    
    // 设置splitter左右各占50%
    QList<int> sizes;
    sizes << 1 << 1;
    ui->splitter->setSizes(sizes);
    
    // 在左右栏各创建多个示例TextEdit，测试滚动功能
    // for (int i = 1; i <= 8; ++i) {
    //     createNewTextEdit(ui->leftLayout, QString("# 左侧标题 %1\n这是一个**Markdown**示例\n- 列表项1\n- 列表项2\n- 列表项3\n- 列表项4\n- 列表项5\n\n这是第 %1 个文本框，用于测试滚动功能。\n\n这里添加了更多的内容，以确保文本框有足够的高度。\n\n继续添加内容...\n\n最后一行内容。").arg(i));
    // }
    
    // for (int i = 1; i <= 8; ++i) {
    //     createNewTextEdit(ui->rightLayout, QString("# 右侧标题 %1\n这是右侧的**Markdown**示例\n```cpp\n// C++代码示例 %1\n#include <iostream>\n\nint main() {\n    std::cout << \"Hello, World!\" << std::endl;\n    std::cout << \"这是第 %1 个代码示例\" << std::endl;\n    return 0;\n}\n```\n\n双击编辑此文本，这是第 %1 个文本框...\n\n这里添加了更多的内容，以确保文本框有足够的高度。\n\n继续添加内容...\n\n最后一行内容。").arg(i));
    // }

    // 加载配置文件
    QString configPath = QCoreApplication::applicationDirPath() + "/config.ini";
    QSettings settings(configPath, QSettings::IniFormat);
    lastDir = settings.value("lastDir", QDir::homePath()).toString();
}

MainWindow::~MainWindow()
{
    // 保存配置文件
    QString configPath = QCoreApplication::applicationDirPath() + "/config.ini";
    QSettings settings(configPath, QSettings::IniFormat);
    settings.setValue("lastDir", lastDir);
    delete ui;
}

void MainWindow::onTextEditEditingFinished()
{
    // 处理编辑完成事件，可以在这里保存数据等
    CustomTextEdit *textEdit = qobject_cast<CustomTextEdit*>(sender());
    if (textEdit) {
        // 更新存储的原始字符串
        m_textEditMap[textEdit] = textEdit->originalText();
    }
}

void MainWindow::parseFile()
{
    // 打开文件选择对话框，使用lastDir作为默认路径
    fileNameOpened = QFileDialog::getOpenFileName(this, "选择文件", lastDir, "Files (*.cpp *.h *.hpp *.c *.cc *.db *.py);;All Files (*.*)");
    if (!fileNameOpened.isEmpty()) {
        QString newDir = QFileInfo(fileNameOpened).absolutePath();
        if (newDir != lastDir) {
            lastDir = newDir;
            // 保存配置文件
            QString configPath = QCoreApplication::applicationDirPath() + "/config.ini";
            QSettings settings(configPath, QSettings::IniFormat);
            settings.setValue("lastDir", lastDir);
        }

        // 初始化数据库
        QString dbName;
        if(fileNameOpened.endsWith("db"))
            dbName = fileNameOpened;
        else
            dbName = fileNameOpened+".db";
        if (!m_dbHandler.initDatabase(dbName)) {
            qDebug() << "Failed to initialize database:" << m_dbHandler.getLastError() << dbName;
        } else {
            qDebug() << "Database initialized successfully, " << dbName;
        }

        // 解析文件并显示结果
        if(fileNameOpened.endsWith(".db")){
            showDBParsedResult();
        }else if(fileNameOpened.endsWith(".py")){
            showPyParsedResult(fileNameOpened);
        }else{
            showCppParsedResult(fileNameOpened);
        }
    }
}

void MainWindow::showDBParsedResult()
{
    // 清空左右布局
    QLayoutItem *item;
    while ((item = ui->leftLayout->takeAt(0)) != nullptr) {
        delete item->widget();
        delete item;
    }

    while ((item = ui->rightLayout->takeAt(0)) != nullptr) {
        delete item->widget();
        delete item;
    }

    // 准备保存到数据库的代码块列表
    dbBlocks = m_dbHandler.getAllCodeBlocks();
    qDebug() << "find blocks from db, " << dbBlocks.size();

    // 显示所有块
    m_blocks = 0;
    if (!dbBlocks.isEmpty()) {
        for (int i = 0; i < dbBlocks.size(); i++) {
            const stCodeBlock &block = dbBlocks[i];
            createNewTextEdit(ui->leftLayout, block.code);
            qDebug() << block.code;
            createNewTextEdit(ui->rightLayout, block.comment);
            m_blocks += 1;
        }
    } else {
        createNewTextEdit(ui->leftLayout, "# 文件内容块\n未找到任何内容块。");
    }
}

void MainWindow::keyPressEvent(QKeyEvent *event)
{
    // 检测ESC键
    if (event->key() == Qt::Key_Escape) {
        // 退出程序
        QApplication::exit();
        return;
    }
    QMainWindow::keyPressEvent(event);
}

void MainWindow::showCppParsedResult(const QString &filePath)
{
    // 清空左右布局
    QLayoutItem *item;
    while ((item = ui->leftLayout->takeAt(0)) != nullptr) {
        delete item->widget();
        delete item;
    }
    
    while ((item = ui->rightLayout->takeAt(0)) != nullptr) {
        delete item->widget();
        delete item;
    }

    // 解析文件
    if (!m_cppParser.parseFile(filePath)) {
        // 显示解析失败信息
        createNewTextEdit(ui->leftLayout, "# 解析失败\n无法解析指定的C/C++文件。");
        return;
    }
    
    // 获取解析结果
    QVector<stCodeBlock> blocks = m_cppParser.getBlocks();
    

    // 在左侧显示所有块
    m_blocks = 0;
    if (!blocks.isEmpty()) {
        for (int i = 0; i < blocks.size(); i++) {
            const stCodeBlock &block = blocks[i];
            QString content = QString("```cpp\n%1\n```\n")
                              .arg(block.code);
            createNewTextEdit(ui->leftLayout, content);
            createNewTextEdit(ui->rightLayout, QString(""));

            // 添加到数据库代码块列表
            stCodeBlock dbBlock;
            dbBlock.id = 0; // 0表示让数据库自动生成ID
            dbBlock.startLine = block.startLine+1;
            dbBlock.endLine = block.endLine+1;
            dbBlock.code = content;
            dbBlock.comment = QString("");
            dbBlocks.append(dbBlock);

            m_blocks += 1;
        }
    } else {
        createNewTextEdit(ui->leftLayout, "# 文件内容块\n未找到任何内容块。");
    }
}

void MainWindow::showPyParsedResult(const QString &filePath)
{
    // 清空左右布局
    QLayoutItem *item;
    while ((item = ui->leftLayout->takeAt(0)) != nullptr) {
        delete item->widget();
        delete item;
    }

    while ((item = ui->rightLayout->takeAt(0)) != nullptr) {
        delete item->widget();
        delete item;
    }

    // 解析文件
    if (!m_pyParser.parseFile(filePath)) {
        // 显示解析失败信息
        createNewTextEdit(ui->leftLayout, "# 解析失败\n无法解析指定的.py文件。");
        return;
    }

    // 获取解析结果
    QVector<stCodeBlock> blocks = m_pyParser.getBlocks();

    // 在左侧显示所有块
    m_blocks = 0;
    if (!blocks.isEmpty()) {
        qDebug("find %d blocks", blocks.size());
        for (int i = 0; i < blocks.size(); i++) {
            const stCodeBlock &block = blocks[i];
            QString content = QString("```python\n%1\n```\n")
                              .arg(block.code);
            createNewTextEdit(ui->leftLayout, content);
            createNewTextEdit(ui->rightLayout, QString(""));

            // 添加到数据库代码块列表
            stCodeBlock dbBlock;
            dbBlock.id = 0; // 0表示让数据库自动生成ID
            dbBlock.startLine = block.startLine+1;
            dbBlock.endLine = block.endLine+1;
            dbBlock.code = content;
            dbBlock.comment = QString("").arg(i+1);
            dbBlocks.append(dbBlock);

            m_blocks += 1;
        }
    } else {
        createNewTextEdit(ui->leftLayout, "# 文件内容块\n未找到任何内容块。");
    }
}

QString MainWindow::createDataMarkdownHtml()
{
    QString html_head = R"(
<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>code notes</title>
    <script src="https://cdn.jsdelivr.net/npm/marked/marked.min.js"></script>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; font-family: 'Segoe UI', sans-serif; }
        .page-container { display: flex; width: 100vw; height: 100vh; overflow: hidden; }
        .code-column { width: 45%; height: 100%; background: #1e1e1e; color: #dcdcdc; overflow-y: auto; padding: 20px; border-right: 1px solid #333; }
        .explain-column { width: 55%; height: 100%; background: #f8f9fa; overflow-y: auto; padding: 20px; }
        .code-block, .explain-block { margin-bottom: 30px; padding: 15px; border-radius: 8px; }
        .code-block { background: #2d2d2d; position: relative; }
        .explain-block { background: white; box-shadow: 0 1px 3px rgba(0,0,0,0.1); }
        .code-block h3 { color: #61afef; margin-bottom: 10px; font-size: 16px; }
        .explain-block h3 { color: #2d3748; margin-bottom: 10px; font-size: 16px; }
        .code-content { font-family: 'Consolas', monospace; font-size: 14px; line-height: 1.6; white-space: pre-wrap; }
        .explain-content { color: #4a5568; font-size: 14px; line-height: 1.8; }
        .save-btn { background: transparent; border: none; color: transparent;}
        .code-block.active { border: 2px solid #61afef; }
        .explain-block.active { border-left: 4px solid #61afef; background: #f0f8ff; }
        .header { padding: 10px 20px; background: #333; color: 333; text-align: center; }
        @media (max-width: 768px) { .page-container { flex-direction: column; } .code-column, .explain-column { width: 100%; height: 50%; } }
        table {
            border-collapse: collapse;
            width: 100%;
            margin: 20px 0;
            box-shadow: 0 2px 5px rgba(0, 0, 0, 0.05);
            border: 1px solid #ddd;
        }

        th, td {
            border: 1px solid #ddd;
            padding: 12px 15px;
            text-align: left;
        }

        th {
            background-color: #3498db;
            color: white;
            font-weight: 600;
        }

        tr:nth-child(even) {
            background-color: #f8f9fa;
        }

        tr:hover {
            background-color: #f1f8ff;
        }

        ul, ol {
            padding-left: 2em;
            margin: 1em 0;
        }

        li {
            margin: 0.5em 0;
        }

        hr {
            margin: 1.5em 0;
            border: none;
            border-top: 1px solid #ddd;
        }

        .explain-content h1, h2, h3, h4, h5, h6 {
          margin: 30px 0 15px 0;
        }

        .explain-content pre {
            background-color: #1e1e1e;
            border-radius: 6px;
            padding: 1em;
            margin: 1em 0;
            white-space: pre-wrap;
            word-wrap: break-word;
        }

        .explain-content code {
            font-family: 'Consolas', 'Monaco', monospace;
            font-size: 13px;
            line-height: 1.5;
            color: #dcdcdc;
            white-space: inherit;
        }

        .code-content pre,
        .code-content code {
            background-color: transparent;
            border: none;
            padding: 0;
            color: inherit;
            white-space: pre-wrap;
            word-wrap: break-word;
        }

        .explain-content h1 code,
        .explain-content h2 code,
        .explain-content h3 code,
        .explain-content h4 code,
        .explain-content td code,
        .explain-content p code,
        .explain-content li code {
            background-color: hsla(0, 0%, 80%, 0.0);
            color: #ff5956 !important;
            padding: 2px 6px;
            border-radius: 3px;
            font-size: 0.9em;
        }
    </style>
</head>
<body>
    <div class="page-container">
)";

    QString code_column = R"(<div class="code-column" id="codeColumn">)";
    // 遍历左侧布局
    for (int i = 0; i < ui->leftLayout->count(); ++i) {
        QString code_block = QString(R"(
        <div class="code-block" data-id="block%1" id="block%1">
            <div class="code-content"></div>
        </div>
)").arg(i);
        code_column += code_block;
    }
    code_column += QString(R"(</div>
)");

    QString explain_column = R"(<div class="explain-column" id="explainColumn">)";
    // 遍历右侧布局
    for (int i = 0; i < ui->rightLayout->count(); ++i) {
        QString explain_block = QString(R"(
        <div class="explain-block" data-id="block%1" id="explainBlock%1">
            <div class="explain-content"></div>
        </div>
)").arg(i);
        explain_column += explain_block;
    }
    explain_column += QString("    </div>");

    QString code_column_content;
    for (int i = 0; i < ui->leftLayout->count(); ++i) {
        QLayoutItem *item = ui->leftLayout->itemAt(i);
        if (item) {
            CustomTextEdit *textEdit = qobject_cast<CustomTextEdit*>(item->widget());
            if (textEdit) {
                QString content = textEdit->originalText();
                content.replace("`", "\\`");
                QString item_index = QString("block%1 : `").arg(i);
                code_column_content += item_index;
                code_column_content += content;
            }
        }
        code_column_content += "`";
        if(i+1 < ui->leftLayout->count()){
            code_column_content += QString(R"(,
)");
        }
    }

    QString explain_column_content;
    for (int i = 0; i < ui->rightLayout->count(); ++i) {
        QLayoutItem *item = ui->rightLayout->itemAt(i);
        if (item) {
            CustomTextEdit *textEdit = qobject_cast<CustomTextEdit*>(item->widget());
            if (textEdit) {
                QString content = textEdit->originalText();
               content.replace("`", "\\`");
                QString item_index = QString("block%1 : `").arg(i);
                explain_column_content += item_index;
                explain_column_content += content;
                //qDebug() << "explain_column_content " << content;
            }
        }
        explain_column_content += "`";
        if(i+1 < ui->rightLayout->count()){
            explain_column_content += QString(R"(,
)");
        }
    }

    QString html_foot = QString(R"(
</div>
    <script>
        const blockCodeContents = {
            %1
        };

        const blockExplainContents = {
            %2
        };

        // 获取blockCodeContents的item大小
        const blockCodeContentsSize = Object.keys(blockCodeContents).length;
        console.log('blockCodeContents的item大小:', blockCodeContentsSize);

        window.addEventListener('DOMContentLoaded', function() {
            for (let i = 0; i < blockCodeContentsSize; i++) {
                const blockId = `block${i}`;
                const explainBlockId = `explainBlock${i}`;
                document.getElementById(blockId).querySelector('.code-content').innerHTML = marked.parse(blockCodeContents[blockId]);
                document.getElementById(explainBlockId).querySelector('.explain-content').innerHTML = marked.parse(blockExplainContents[blockId]);
            }
        });

        const codeColumn = document.getElementById('codeColumn');
    codeColumn.addEventListener('scroll', () => {
        let active = null;
        document.querySelectorAll('.code-block').forEach(block => {
            const rect = block.getBoundingClientRect();
            if (rect.top <= 200 && rect.bottom >= 200) active = block;
        });
        document.querySelectorAll('.code-block, .explain-block').forEach(el => el.classList.remove('active'));
        if (active) {
            active.classList.add('active');
            document.querySelector(`.explain-block[data-id="${active.dataset.id}"]`).classList.add('active');
        }
    });

    document.getElementById('saveButton').addEventListener('click', function() {
        const htmlContent = document.documentElement.outerHTML;
        const blob = new Blob([htmlContent], { type: 'text/html' });
        const a = document.createElement('a');
        a.href = URL.createObjectURL(blob);
        const currentPath = window.location.pathname;
        const originalFileName = currentPath.split(/[\\/]/).pop();
        const fileName = originalFileName
                             ? (originalFileName.endsWith('.html') ? originalFileName : `${originalFileName}.html`)
                             : 'code_notes.html';
        a.download = fileName;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(a.href);

        this.textContent = 'save success';
        setTimeout(() => this.textContent = 'save context', 1500);
    });
    </script>
        </body>
        </html>)").arg(code_column_content, explain_column_content);

    return html_head + code_column + explain_column + html_foot;
}

QString MainWindow::createDataMarkdownHtml_02()
{
    QString html_head = R"(
<!DOCTYPE html>
<html lang="zh">
<head>
    <meta http-equiv="Content-Type" content="text/html; charset=UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>code notes</title>
    <link rel="stylesheet" href="https://melonbo.github.io/css/pylit.css">
    <script src="https://cdn.jsdelivr.net/npm/marked/marked.min.js"></script>
</head>
<body>
<div id="container">
)";

    QString code_column;
    // 遍历左侧布局
    for (int i = 0; i < ui->leftLayout->count(); ++i) {
        QString code_block = QString(R"(
    <div class="section" id="section-%1">
        <div class="docs doc-strings">

        </div>
        <div class="code">

        </div>
    </div>


)").arg(i);
        code_column += code_block;
    }

    QString code_column_content;
    for (int i = 0; i < ui->leftLayout->count(); ++i) {
        QLayoutItem *item = ui->leftLayout->itemAt(i);
        if (item) {
            CustomTextEdit *textEdit = qobject_cast<CustomTextEdit*>(item->widget());
            if (textEdit) {
                QString content = textEdit->originalText();
                content.replace("`", "\\`");
                QString item_index = QString("block%1 : `").arg(i+1);
                code_column_content += item_index;
                code_column_content += content;
            }
        }
        code_column_content += "`";
        if(i+1 < ui->leftLayout->count()){
            code_column_content += QString(R"(,
)");
        }
    }

    QString explain_column_content;
    for (int i = 0; i < ui->rightLayout->count(); ++i) {
        QLayoutItem *item = ui->rightLayout->itemAt(i);
        if (item) {
            CustomTextEdit *textEdit = qobject_cast<CustomTextEdit*>(item->widget());
            if (textEdit) {
                QString content = textEdit->originalText();
                content.replace("`", "\\`");
                QString item_index = QString("block%1 : `").arg(i+1);
                explain_column_content += item_index;
                explain_column_content += content;
                //qDebug() << "explain_column_content " << content;
            }
        }
        explain_column_content += "`";
        if(i+1 < ui->rightLayout->count()){
            explain_column_content += QString(R"(,
)");
        }
    }

    QString html_foot = QString(R"(
</div>
    <script>
        const blockCodeContents = {
            %1
        };

        const blockExplainContents = {
            %2
        };

        const blockCodeContentsSize = Object.keys(blockCodeContents).length;
        window.addEventListener('DOMContentLoaded', function() {
            for (let i = 0; i < blockCodeContentsSize; i++) {
                const elementId = `section-${i}`;
                const blockId = `block${i+1}`;
                const explainBlockId = `explainBlock${i+1}`;
                document.getElementById(elementId).querySelector('.docs').innerHTML = marked.parse(blockCodeContents[blockId]);
                document.getElementById(elementId).querySelector('.code').innerHTML = marked.parse(blockExplainContents[blockId]);
            }
        });

    </script>
        </body>
        </html>)").arg(code_column_content, explain_column_content);

    return html_head + code_column + html_foot;
}

void MainWindow::saveFile()
{
    QString content = createDataMarkdownHtml();

    // 保存文件
    QString filePathHtml;
    if(fileNameOpened.endsWith(".db")){
        filePathHtml = fileNameOpened;
        filePathHtml.replace(".db", ".html");
    }
    else {
        // 检查数据库文件是否存在
        QFile dbFile(fileNameOpened);
        if (dbFile.exists()) {
            // 弹出确认对话框
            int result = QMessageBox::question(this, "确认重置", "数据库文件已存在，是否重置？", QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
            if (result == QMessageBox::No) {
                return; // 用户选择不重置，直接返回
            }
        }
        if(!fileNameOpened.endsWith(".html"))
            filePathHtml = fileNameOpened + ".html";
    }

    saveHtml(filePathHtml, content);
    content = createDataMarkdownHtml_02();
    saveHtml(filePathHtml+".html", content);
    saveDB();
}

void MainWindow::saveHtml(QString filePath, QString content)
{
    qDebug() << "save to " << filePath;
    if (!filePath.isEmpty()) {
        // 更新lastDir
        lastDir = QFileInfo(filePath).absolutePath();

        // 保存文件
        QFile file(filePath);
        if (file.open(QIODevice::WriteOnly | QIODevice::Text)) {
            QTextStream out(&file);
            out << content;
            file.close();
        }
    }
}

void MainWindow::saveDB()
{
    qDebug() << "save to db";
    for (int i = 0; i < ui->leftLayout->count(); ++i) {
        QLayoutItem *item = ui->leftLayout->itemAt(i);
        if (item) {
            CustomTextEdit *textEdit = qobject_cast<CustomTextEdit*>(item->widget());
            if (textEdit) {
                dbBlocks[i].code = textEdit->originalText();
                //qDebug() << "code :" << dbBlocks[i].code;
            }
        }
    }

    for (int i = 0; i < ui->rightLayout->count(); ++i) {
        QLayoutItem *item = ui->rightLayout->itemAt(i);
        if (item) {
            CustomTextEdit *textEdit = qobject_cast<CustomTextEdit*>(item->widget());
            if (textEdit) {
                dbBlocks[i].comment = textEdit->originalText();
                //qDebug() << "comment :" << dbBlocks[i].comment;
            }
        }
    }

    // 保存到数据库
    if (!m_dbHandler.saveCodeBlocks(dbBlocks)) {
        qDebug() << "Failed to save code blocks to database:" << m_dbHandler.getLastError();
    } else {
        qDebug() << "Code blocks saved to database successfully";
    }
}

void MainWindow::createNewTextEdit(QVBoxLayout *layout, const QString &initialText)
{
    CustomTextEdit *textEdit = new CustomTextEdit(this);
    textEdit->setOriginalText(initialText);
    
    // 连接编辑完成信号
    connect(textEdit, &CustomTextEdit::editingFinished, this, &MainWindow::onTextEditEditingFinished);
    
    // 添加到布局
    layout->addWidget(textEdit);
    
    // 保存到映射中
    m_textEditMap[textEdit] = initialText;
}

void MainWindow::insertBlock()
{
    createNewTextEdit(ui->leftLayout, "");
    createNewTextEdit(ui->rightLayout, "");
    insertItemToDB();
    m_blocks += 1;
}

void MainWindow::deleteBlock()
{
    deleteLastTextEdit(ui->leftLayout);
    deleteLastTextEdit(ui->rightLayout);
    deletelastItemInDB();
    m_blocks -= 1;
}

void MainWindow::insertItemToDB()
{
    stCodeBlock dbBlock;
    dbBlock.id = 0; // 0表示让数据库自动生成ID
    dbBlock.startLine = 0;
    dbBlock.endLine = 0;
    dbBlock.code = "";
    dbBlock.comment = "";
    dbBlocks.append(dbBlock);
}

void MainWindow::deletelastItemInDB()
{
    if(dbBlocks.size() > 0)
        dbBlocks.removeLast();
}

void MainWindow::deleteLastTextEdit(QVBoxLayout *layout)
{
    if (layout->count() > 0) {
        QLayoutItem *item = layout->takeAt(layout->count() - 1);
        if (item) {
            CustomTextEdit *textEdit = qobject_cast<CustomTextEdit*>(item->widget());
            if (textEdit) {
                // 从映射中移除
                m_textEditMap.remove(textEdit);
                // 删除文本编辑框
                textEdit->deleteLater();
            }
            // 删除布局项
            delete item;
        }
    }
}
