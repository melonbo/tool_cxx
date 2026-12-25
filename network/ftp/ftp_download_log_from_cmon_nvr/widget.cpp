#include "widget.h"
#include "ui_widget.h"
#include <QDebug>
#include <QDir>
#include <QDateTime>
#include <QMessageBox>

Widget::Widget(QWidget *parent) :
    QWidget(parent),
    ui(new Ui::Widget),
    m_configManager(ConfigManager::instance()),
    m_discovery(nullptr),
    m_downloadingCount(0),
    m_isDownloading(false)
{
    ui->setupUi(this);
    initUI();
    loadConfig();
}

Widget::~Widget()
{
    stopAllDownloads();
    if (m_discovery) {
        m_discovery->stop();
        delete m_discovery;
    }
    saveConfig();
    delete ui;
}

void Widget::initUI()
{
    setWindowTitle("CMON&NVR LOG DOWNLOAD");
    resize(900, 550);

    m_discovery = new MulticastDiscovery(this);
    m_discovery->setSendAddress("239.192.0.1", 9001);
    m_discovery->setReceiveAddress("239.192.0.11", 9011);

    connect(m_discovery, SIGNAL(sigServerDiscovered(QString)), this, SLOT(onServerDiscovered(QString)));
}

void Widget::loadConfig()
{
    m_configManager->load();
    ui->lineEdit_ftp_user->setText(m_configManager->getFtpUser());
    ui->lineEdit_ftp_password->setText(m_configManager->getFtpPassword());
    ui->lineEdit_ftp_port->setText(QString::number(m_configManager->getFtpPort()));
    ui->lineEdit_ftp_addr->setPlainText(m_configManager->getFtpAddr());
    m_serverList = m_configManager->getServerList();
    //ui->lineEdit_download_path->setText(m_configManager->getRemotePath());
}

void Widget::saveConfig()
{
    m_configManager->setFtpUser(ui->lineEdit_ftp_user->text());
    m_configManager->setFtpPassword(ui->lineEdit_ftp_password->text());
    m_configManager->setFtpPort(ui->lineEdit_ftp_port->text().toInt());
    m_configManager->setFtpAddr(ui->lineEdit_ftp_addr->toPlainText().trimmed());
    m_serverList = getServerIPs();
    m_configManager->setServerList(m_serverList);
    //m_configManager->setRemotePath(ui->lineEdit_download_path->text());
    m_configManager->save();
}

QStringList Widget::getRemotePaths()
{
    QString text = ui->lineEdit_download_path->text().trimmed();
    if (text.isEmpty()) {
        return QStringList() << "/dev/shm" << "/home/root/app/video/disk1/log" << "/home/root/app/video/disk1/logs" << "/userdata/log";
    }
    return text.split(QRegExp("\\s+"), QString::SkipEmptyParts);
}

QStringList Widget::getServerIPs()
{
    QString text = ui->lineEdit_ftp_addr->toPlainText().trimmed();
    if (text.isEmpty()) {
        return QStringList();
    }
    return text.split(QRegExp("\\s+"), QString::SkipEmptyParts);
}

void Widget::on_pushButton_start_download_clicked()
{
    if (m_isDownloading) {
        return;
    }

    QStringList ips = getServerIPs();
    if (ips.isEmpty()) {
        ui->textBrowser->append("[错误] 请输入服务器IP地址");
        return;
    }

    QString trainNo = ui->lineEdit_train_no->text().trimmed();
    if (trainNo.isEmpty()) {
        QMessageBox::warning(this, "提示", "请输入车号");
        ui->lineEdit_train_no->setFocus();
        return;
    }

    QString dirName = trainNo;
    dirName.replace('/', '_').replace('\\', '_');
    QString trainDir = QDir(QDir::currentPath()).filePath(dirName);
    if (QDir(trainDir).exists()) {
        QMessageBox::StandardButton ret = QMessageBox::question(
            this, "车号已存在",
            QString("车号文件夹已存在：\n%1\n\n是否覆盖？").arg(trainDir),
            QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
        if (ret != QMessageBox::Yes) {
            ui->textBrowser->append("[取消] 用户取消，放弃下载");
            return;
        }
    }

    startDownloadFromServers();
}

void Widget::on_pushButton_stop_download_clicked()
{
    stopAllDownloads();
}

void Widget::on_checkBox_discovery_stateChanged(int state)
{
    if (state == Qt::Checked) {
        m_discovery->start();
        ui->lineEdit_ftp_addr->clear();
        ui->textBrowser->append("[信息] 组播发现已启动");
    } else {
        m_discovery->stop();
        ui->textBrowser->append("[信息] 组播发现已停止");
    }
}

void Widget::onServerDiscovered(QString ip)
{
    ui->textBrowser->append(QString("[发现] 新设备: %1").arg(ip));
    if (!ui->lineEdit_ftp_addr->toPlainText().contains(ip + " ")) {
        ui->lineEdit_ftp_addr->insertPlainText(ip + " ");
    }
}

void Widget::onDownloadLog(QString log)
{
    ui->textBrowser->append(log);
}

void Widget::onDownloadFinished(QString ip, bool success)
{
    m_downloadingCount--;
    if (m_downloadingCount <= 0) {
        m_isDownloading = false;
        ui->textBrowser->append("[完成] 所有下载任务已结束");
        updateDownloadButtonState();
    }
}

void Widget::startDownloadFromServers()
{
    QStringList ips = getServerIPs();
    QStringList remotePaths = getRemotePaths();
    QString trainNo = ui->lineEdit_train_no->text().trimmed();
    trainNo.replace('/', '_').replace('\\', '_');
    QString localPath = QDir(QDir::currentPath()).filePath(trainNo);
    QString user = ui->lineEdit_ftp_user->text();
    QString password = ui->lineEdit_ftp_password->text();
    int port = ui->lineEdit_ftp_port->text().toInt();

    m_isDownloading = true;
    m_downloadingCount = ips.size();
    updateDownloadButtonState();

    ui->textBrowser->append(QString("[开始] 车号: %1, 从 %2 个服务器下载，远程路径: %3, 保存到: %4")
                             .arg(trainNo).arg(ips.size()).arg(remotePaths.join(", ")).arg(localPath));

    for (const QString& ip : ips) {
        FtpDownloader* downloader = new FtpDownloader(this);
        downloader->setServerInfo(ip, user, password, port);
        downloader->setRemotePaths(remotePaths);
        downloader->setLocalBasePath(localPath);

        connect(downloader, SIGNAL(sigLog(QString)), this, SLOT(onDownloadLog(QString)));
        connect(downloader, SIGNAL(sigDownloadFinished(QString, bool)), this, SLOT(onDownloadFinished(QString, bool)));

        m_downloaders.append(downloader);
        downloader->startDownload();
    }
}

void Widget::stopAllDownloads()
{
    for (FtpDownloader* downloader : m_downloaders) {
        downloader->stopDownload();
    }

    for (FtpDownloader* downloader : m_downloaders) {
        downloader->wait(5000);
        delete downloader;
    }
    m_downloaders.clear();
    m_isDownloading = false;
    m_downloadingCount = 0;
    updateDownloadButtonState();
}

void Widget::updateDownloadButtonState()
{
    ui->pushButton_start_download->setEnabled(!m_isDownloading);
    ui->pushButton_stop_download->setEnabled(m_isDownloading);
}

void Widget::keyPressEvent(QKeyEvent *event)
{
    switch (event->key()) {
    case Qt::Key_Escape:
        this->close();
        break;
    default:
        QWidget::keyPressEvent(event);
    }
}
