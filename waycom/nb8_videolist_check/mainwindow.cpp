#include "mainwindow.h"
#include "ui_mainwindow.h"
#include <QFileDialog>
#include <QKeyEvent>
#include <QMessageBox>
#include <QDir>
#include <QDirIterator>
#include <QTextStream>
#include <QTextDocument>
#include <QDebug>

MainWindow::MainWindow(QWidget *parent) :
    QMainWindow(parent),
    ui(new Ui::MainWindow),
    m_workerThread(nullptr),
    m_parser(nullptr)
{
    ui->setupUi(this);

    QSettings settings("waycom", "Nb8VideolistCheck");
    m_selectedPath = settings.value("lastPath", QDir::currentPath()).toString();
    ui->lineEdit_path->setText(m_selectedPath);
}

MainWindow::~MainWindow()
{
    QSettings settings("waycom", "Nb8VideolistCheck");
    settings.setValue("lastPath", m_selectedPath);

    if (m_workerThread) {
        m_workerThread->quit();
        m_workerThread->wait();
        delete m_workerThread;
    }
    delete ui;
}

void MainWindow::on_pushButton_path_clicked()
{
    QString dir = QFileDialog::getExistingDirectory(this, tr("选择文件夹"), m_selectedPath);
    if (!dir.isEmpty()) {
        m_selectedPath = dir;
        ui->lineEdit_path->setText(dir);
    }
}

void MainWindow::on_pushButton_start_clicked()
{
    ui->textEdit->clear();
    m_selectedPath = ui->lineEdit_path->text();
    ui->textEdit->append(tr("搜索文件夹 %1").arg(m_selectedPath));
    if (m_selectedPath.isEmpty()) {
        QMessageBox::warning(this, tr("警告"), tr("请选择文件夹"));
        return;
    }
    findVideolistFiles();
    parseVideolistFiles();
}

void MainWindow::keyPressEvent(QKeyEvent *event)
{
    if (event->key() == Qt::Key_Escape) {
        event->accept();
        close();
    } else {
        QMainWindow::keyPressEvent(event);
    }
}

void MainWindow::findVideolistFiles()
{
    m_videolistFiles.clear();
    QDirIterator it(m_selectedPath, QStringList() << "videoList.txt", QDir::Files, QDirIterator::Subdirectories);
    while (it.hasNext()) {
        it.next();
        m_videolistFiles.append(it.filePath());
        ui->textEdit->append(tr("找到文件 %1").arg(it.filePath()));
    }
}

void MainWindow::parseVideolistFiles()
{
    if (m_videolistFiles.isEmpty()) {
        return;
    }

    if (m_workerThread) {
        m_workerThread->quit();
        m_workerThread->wait();
        delete m_workerThread;
    }

    m_workerThread = new QThread(this);
    m_parser = new VideoParser();
    m_parser->setSelectedPath(m_selectedPath);
    m_parser->moveToThread(m_workerThread);

    connect(m_parser, &VideoParser::videoFound, this, &MainWindow::onVideoFound);
    connect(m_parser, &VideoParser::parsingStarted, this, &MainWindow::onParsingStarted);
    connect(m_parser, &VideoParser::parsingFinished, this, &MainWindow::onParsingFinished);
    connect(m_parser, &VideoParser::summarizeFinished, this, &MainWindow::onSummarizeFinished);
    connect(m_parser, &VideoParser::sendMessage, this, &MainWindow::onSendMessage);
    connect(m_workerThread, &QThread::finished, m_parser, &QObject::deleteLater);
    connect(m_workerThread, &QThread::finished, m_workerThread, &QObject::deleteLater);

    m_workerThread->start();

    for (const QString &file : m_videolistFiles) {
        QMetaObject::invokeMethod(m_parser, "parseFile", Qt::QueuedConnection, Q_ARG(QString, file));
    }
    QMetaObject::invokeMethod(m_parser, "summarize", Qt::QueuedConnection);
}

void MainWindow::onVideoFound(const VideoInfo &info)
{
    ui->textEdit->append(tr("视频 %1 大小 %2 时间 %3 通道 %4")
                         .arg(info.videoPath).arg(info.videoSize).arg(info.timeDiff).arg(info.channel));
    if (ui->textEdit->document()->lineCount() > 2000) {
        ui->textEdit->clear();
    }
}
void MainWindow::onParsingStarted(const QString &filePath)
{
    ui->textEdit->append(tr("文件解析开始 %1").arg(filePath));
}
void MainWindow::onParsingFinished(const QString &filePath, float* bps)
{
    ui->textEdit->append(tr("文件解析完成 %1").arg(filePath));
    for (int i = 0; i < MAX_CHANNEL; i++) {
        ui->textEdit->append(
            QString(tr("通道 %1, 波特率 %2 Mbps"))
                .arg(i+1)
                .arg((double)bps[i], 0, 'f', 2)
        );
    }
}
void MainWindow::onSummarizeFinished(float* bps)
{
    ui->textEdit->append(tr("汇总完成"));
    for (int i = 0; i < MAX_CHANNEL; i++) {
        ui->textEdit->append(
            QString(tr("通道 %1, 波特率 %2 Mbps"))
                .arg(i+1)
                .arg((double)bps[i], 0, 'f', 2)
        );
    }
}
void MainWindow::onSendMessage(const QString &message)
{
    ui->textEdit->append(message);
}
