#include "mainwindow.h"
#include "ui_mainwindow.h"
#include <QMessageBox>
#include <QSettings>
#include <QTimer>
#include <cstdio>
#include <QDir>
#include <QKeyEvent>

MainWindow::MainWindow(QWidget *parent)
    : QMainWindow(parent)
    , ui(new Ui::MainWindow)
{
    ui->setupUi(this);
    //从系统配置中读取项目
    QSettings settings("waycom", "get_emmc_stat");
    project = settings.value("project", "CD1").toString();
    if(project.isEmpty()){
        project = "CD1";
    }
    ui->comboBox->setCurrentText(project);
    resetIPList();
    //添加当前路径

    // 创建 SSH 线程
    sshThread = new QThread(this);
    sshClient = new SshClient();
    sshClient->moveToThread(sshThread);
    sshThread->start();

    initsshClient();
}

MainWindow::~MainWindow()
{
    if (sshThread && sshThread->isRunning()) {
        sshThread->quit();
        sshThread->wait(5000);
    }
    delete sshClient;
    delete ui;
}

void MainWindow::initsshClient()
{
    QObject::connect(sshClient, &SshClient::connected, this, [this]() {
        printf("[SUCCESS] SSH connected successfully!\n");
        fflush(stdout);
        this->ui->textBrowser->append(QString("连接成功"));
        
        // 上传 mmc 文件到 /home/root/app/
        printf("[DEBUG] Uploading mmc to /home/root/app/mmc\n");
        fflush(stdout);
        this->ui->textBrowser->append(QString("上传文件: mmc -> /home/root/app/mmc"));
        QMetaObject::invokeMethod(sshClient, "uploadFile", 
            Qt::QueuedConnection, 
            Q_ARG(QString, "mmc"), 
            Q_ARG(QString, "/home/root/app/mmc"));
    }, Qt::QueuedConnection);

    QObject::connect(sshClient, &SshClient::disconnected, this, [this]() {
        printf("[DEBUG] SSH disconnected\n");
        fflush(stdout);
        this->ui->textBrowser->append(QString("[DEBUG] SSH disconnected"));
        
        // 处理下一个主机
        m_currentHostIndex++;
        connectToNextHost();
    }, Qt::QueuedConnection);

    QObject::connect(sshClient, &SshClient::sftpInitialized, this, [this]() {
        printf("[DEBUG] SFTP channel initialized\n");
        fflush(stdout);
        this->ui->textBrowser->append(QString("[DEBUG] SFTP channel initialized"));
    }, Qt::QueuedConnection);

    QObject::connect(sshClient, &SshClient::sftpError, this, [this](const QString &error) {
        printf("[ERROR] SFTP error: %s\n", error.toUtf8().constData());
        fflush(stdout);
        this->ui->textBrowser->append(QString("[ERROR] SFTP error: ") + error);
    }, Qt::QueuedConnection);

    QObject::connect(sshClient, &SshClient::connectionError, this, [this](QSsh::SshError error) {
        QString errorStr;
        switch (error) {
        case QSsh::SshNoError: errorStr = "No error"; break;
        case QSsh::SshSocketError: errorStr = "Socket error"; break;
        case QSsh::SshTimeoutError: errorStr = "Connection timeout"; break;
        case QSsh::SshProtocolError: errorStr = "Protocol error"; break;
        case QSsh::SshHostKeyError: errorStr = "Host key error"; break;
        case QSsh::SshAuthenticationError: errorStr = "Authentication failed"; break;
        case QSsh::SshClosedByServerError: errorStr = "Closed by server"; break;
        case QSsh::SshInternalError: errorStr = "Internal error"; break;
        default: errorStr = QString("Unknown error (%1)").arg(error);
        }
        printf("[ERROR] SSH connection error: %d - %s\n", error, errorStr.toUtf8().constData());
        fflush(stdout);
        this->ui->textBrowser->append(QString("连接失败: ") + errorStr);
        
        // 连接失败也继续处理下一个主机
        m_currentHostIndex++;
        connectToNextHost();
    }, Qt::QueuedConnection);

    QObject::connect(sshClient, &SshClient::commandOutputReady, this, [this](const QString &output) {
        printf("[STDOUT] %s\n", output.toUtf8().constData());
        fflush(stdout);
        this->ui->textBrowser->append(output);
    }, Qt::QueuedConnection);

    QObject::connect(sshClient, &SshClient::commandErrorReady, this, [this](const QString &error) {
        printf("[STDERR] %s", error.toUtf8().constData());
        fflush(stdout);
        this->ui->textBrowser->append(QString("[STDERR] ") + error);
    }, Qt::QueuedConnection);

    QObject::connect(sshClient, &SshClient::commandFinished, this, [this](int exitStatus) {
        printf("[DEBUG] Command finished, exit status: %d\n", exitStatus);
        fflush(stdout);
        this->ui->textBrowser->append(QString("命令执行完成"));
        
        // 断开连接，准备处理下一个主机
        QMetaObject::invokeMethod(sshClient, "disconnectFromHost", Qt::QueuedConnection);
    }, Qt::QueuedConnection);

    QObject::connect(sshClient, &SshClient::uploadFinished, this, [this](bool success) {
        printf("[DEBUG] Upload finished: %s\n", success ? "success" : "failed");
        fflush(stdout);
        this->ui->textBrowser->append(QString("上传文件完成"));
        
        if (success) {
            // 给文件添加执行权限并执行 mmc 命令
            QString command = "chmod +x /home/root/app/mmc && /home/root/app/mmc extcsd read /dev/mmcblk3 | grep -E \"LIFE_TIME|AVG_PE_CYCLES|PRE_EOL_INFO\"";
            if(platform == "rk3568")
                command = "chmod +x /home/root/app/mmc && /home/root/app/mmc extcsd read /dev/mmcblk0 | grep -E \"LIFE_TIME|AVG_PE_CYCLES|PRE_EOL_INFO\"";
            if(platform == "rk3288")
                command = "chmod +x /home/root/app/mmc && /home/root/app/mmc extcsd read /dev/mmcblk1 | grep -E \"LIFE_TIME|AVG_PE_CYCLES|PRE_EOL_INFO\"";
            printf("[DEBUG] Executing command: %s\n", command.toUtf8().constData());
            fflush(stdout);
            this->ui->textBrowser->append(QString("执行命令: ") + command);
            QMetaObject::invokeMethod(sshClient, "executeCommand", 
                Qt::QueuedConnection, Q_ARG(QString, command));
        }
    }, Qt::QueuedConnection);

    QObject::connect(sshClient, &SshClient::downloadProgress, this, [this](qint64 bytesReceived, qint64 bytesTotal) {
        printf("[DEBUG] Download progress: %lld/%lld bytes\n", bytesReceived, bytesTotal);
        fflush(stdout);
        this->ui->textBrowser->append(QString("[DEBUG] Download progress: %1/%2 bytes").arg(bytesReceived).arg(bytesTotal));
    }, Qt::QueuedConnection);

    QObject::connect(sshClient, &SshClient::downloadFinished, this, [this](bool success) {
        printf("[DEBUG] Download finished: %s\n", success ? "success" : "failed");
        fflush(stdout);
        this->ui->textBrowser->append(QString("下载文件完成"));
    }, Qt::QueuedConnection);
}

void MainWindow::connectToClient(const QString &host, const QString &username, const QString &password)
{
    if (sshClient->isConnected()) {
        printf("[DEBUG] Already connected, disconnecting first...\n");
        fflush(stdout);
        this->ui->textBrowser->append(QString("[DEBUG] Already connected, disconnecting first..."));
        QMetaObject::invokeMethod(sshClient, "disconnectFromHost", Qt::QueuedConnection);
    }

    QMetaObject::invokeMethod(sshClient, "setHost", Qt::QueuedConnection, Q_ARG(QString, host));
    QMetaObject::invokeMethod(sshClient, "setPort", Qt::QueuedConnection, Q_ARG(int, 22));
    QMetaObject::invokeMethod(sshClient, "setUsername", Qt::QueuedConnection, Q_ARG(QString, username));
    QMetaObject::invokeMethod(sshClient, "setPassword", Qt::QueuedConnection, Q_ARG(QString, password));
    QMetaObject::invokeMethod(sshClient, "setTimeout", Qt::QueuedConnection, Q_ARG(int, 3));

    printf("[DEBUG] Connecting to host: %s, port: %d, username: %s, platform %s, timeout: %d\n",
           host.toUtf8().constData(), 22, username.toUtf8().constData(), platform.toUtf8().constData(), 3);
    fflush(stdout);
    this->ui->textBrowser->append(QString("[DEBUG] Connecting to host: %1, port: %2, username: %3, platform %4, timeout: %5")
                                   .arg(host).arg(22).arg(username).arg(platform).arg(3));
    
    QMetaObject::invokeMethod(sshClient, "connectToHost", Qt::QueuedConnection);
}

void MainWindow::on_pushButton_clicked()
{
    if(ui->lineEdit_2->text().isEmpty()){
        QMessageBox::warning(this, "警告", "请输入车厢号");
        return;
    }
    trainNo = ui->lineEdit_2->text();    
    project = ui->comboBox->currentText();
    QString hostText = ui->lineEdit->text();

    // 按空格分割IP地址
    m_hostList = hostText.split(QRegExp("\\s+"), QString::SkipEmptyParts);
    m_currentHostIndex = 0;
    
    ui->textBrowser->clear();
    ui->textBrowser->append(QString("开始"));
    ui->textBrowser->append(QString("待连接主机数量: %1").arg(m_hostList.size()));
    
    if (!m_hostList.isEmpty()) {
        connectToNextHost();
    }
}

void MainWindow::connectToNextHost()
{
    QString password = "";
    if (m_currentHostIndex >= m_hostList.size()) {
        ui->textBrowser->append(QString("所有主机处理完成"));
        printf("[DEBUG] All hosts processed\n");
        fflush(stdout);
        saveMessageToFile();
        return;
    }
    
    QString host = m_hostList[m_currentHostIndex];
    ui->textBrowser->append(QString(""));
    ui->textBrowser->append(QString("====================================="));
    ui->textBrowser->append(QString("处理主机 %1/%2: %3").arg(m_currentHostIndex + 1).arg(m_hostList.size()).arg(host));
    ui->textBrowser->append(QString("====================================="));
    
    platform = "a9";
    if(project == "SY3" || project == "CD1-改造" || project == "BJ6")
        if(host == "172.16.42.1" || host == "172.16.42.121"){
            password = "root";
            platform = "rk3288";
        }

    if(project == "CD1-改造")
        if(host.startsWith("172.16.43.")){
            password = "root";
            platform = "rk3568";
        }
    copyFile();
    connectToClient(host, "root", password);
}

void MainWindow::resetIPList()
{
    ui->lineEdit->setText("");
    if(project == "SY3" || project == "BJ15")
        ui->lineEdit->setText("172.16.42.1 172.16.42.121 172.16.43.21 172.16.43.41 172.16.43.61 172.16.43.81 172.16.43.101 172.16.43.121 172.16.7.1 172.16.7.121");
    else if(project == "CD1-改造" || project == "CD1" || project == "CD2")
        ui->lineEdit->setText("172.16.42.1 172.16.42.121 172.16.43.1 172.16.43.21 172.16.43.41 172.16.43.61 172.16.43.81 172.16.43.101 172.16.43.121 172.16.43.221 172.16.7.1 172.16.7.121");
    else if(project == "TJ2")
        ui->lineEdit->setText("172.16.42.1 172.16.42.121 172.16.43.1 172.16.43.61 172.16.43.81 172.16.43.221 172.16.7.1 172.16.7.121");
    else if(project == "NB8")
        ui->lineEdit->setText("172.16.43.21 172.16.43.41 172.16.43.61 172.16.43.81 172.16.43.101 172.16.43.121 172.16.46.1 172.16.46.121");
    else if(project == "BJ6")
        ui->lineEdit->setText("172.16.42.1 172.16.42.121 172.16.43.21 172.16.43.41 172.16.43.61 172.16.43.81 172.16.43.101 172.16.43.121 172.16.43.141 172.16.43.161 172.16.7.1 172.16.7.121");
    else
        ui->lineEdit->setText("172.16.42.1");
}

void MainWindow::on_comboBox_currentTextChanged(const QString &arg1)
{
    project = arg1;
    //参数保存到系统配置
    QSettings settings("waycom", "get_emmc_stat");
    settings.setValue("project", project);
    resetIPList();
}

void MainWindow::saveMessageToFile()
{
    QString fileName = QString("%1_%2.txt").arg(project).arg(trainNo);
    QFile file(fileName);

    //判断文件是否存在，询问是否覆盖
    if(file.exists()){
        int ret = QMessageBox::warning(this, "警告", QString("文件 %1 已存在，是否覆盖？").arg(fileName), QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
        if(ret == QMessageBox::No){
            return;
        }
    }

    if (!file.open(QIODevice::WriteOnly | QIODevice::Text)) {
        QMessageBox::warning(this, "警告", QString("无法打开文件 %1").arg(fileName));
        return;
    }    

    QString message = ui->textBrowser->toPlainText();
    file.write(message.toUtf8());
    file.close();
}

void MainWindow::copyFile()
{
    QString from = QString("%1/%2/mmc").arg(QDir::currentPath()).arg(platform);
    QString dstPath = "mmc";

    if(QFile::exists(dstPath)){
        QFile::remove(dstPath);
    }

    bool ret = QFile::copy(from, dstPath);
}

void MainWindow::keyPressEvent(QKeyEvent *event)
{
    if (event->key() == Qt::Key_Escape) {
        printf("[DEBUG] ESC key pressed, exiting...\n");
        fflush(stdout);
        this->close();
    }
    QMainWindow::keyPressEvent(event);
}
