#include "FtpDownloader.h"
#include <QDir>
#include <QDateTime>
#include <QTextStream>
#include <errno.h>
#include <string>
#include <QDebug>

FtpDownloader::FtpDownloader(QObject *parent) : QThread(parent)
    , m_port(21)
    , m_isRunning(false)
    , m_fileManager(new FileManager(this))
{
}

FtpDownloader::~FtpDownloader()
{
    m_isRunning = false;
    wait();
}

void FtpDownloader::setServerInfo(const QString& ip, const QString& user, const QString& password, int port)
{
    m_ip = ip;
    m_user = user;
    m_password = password;
    m_port = port;
}

void FtpDownloader::setRemotePaths(const QStringList& paths)
{
    m_remotePaths = paths;
}

void FtpDownloader::setLocalBasePath(const QString& path)
{
    m_localBasePath = path;
}

void FtpDownloader::startDownload()
{
    m_isRunning = true;
    start();
}

void FtpDownloader::stopDownload()
{
    m_isRunning = false;
}

void FtpDownloader::run()
{
    emit sigLog(QString("[%1] 开始连接服务器").arg(m_ip));

    if (!connect()) {
        emit sigLog(QString("[%1] 连接失败").arg(m_ip));
        emit sigDownloadFinished(m_ip, false);
        return;
    }

    if (!login()) {
        emit sigLog(QString("[%1] 登录失败").arg(m_ip));
        logout();
        emit sigDownloadFinished(m_ip, false);
        return;
    }

    m_localServerPath = QDir(m_localBasePath).filePath(m_ip);
    if (!createLocalDirectory(m_localServerPath)) {
        emit sigLog(QString("[%1] 创建本地目录失败: %2").arg(m_ip).arg(m_localServerPath));
        logout();
        emit sigDownloadFinished(m_ip, false);
        return;
    }

    emit sigLog(QString("[%1] 开始下载文件，共 %2 个远程路径").arg(m_ip).arg(m_remotePaths.size()));
    for (const QString& remotePath : m_remotePaths) {
        if (!m_isRunning) {
            break;
        }
        emit sigLog(QString("[%1] 处理远程路径: %2").arg(m_ip).arg(remotePath));

        QString localRemoteDir = m_localServerPath + remotePath;
        localRemoteDir.replace('/', QDir::separator());
        if (!createLocalDirectory(localRemoteDir)) {
            emit sigLog(QString("[%1] 创建远程路径本地目录失败: %2").arg(m_ip).arg(localRemoteDir));
            continue;
        }

        downloadDirectory(remotePath, localRemoteDir);
    }

    logout();
    emit sigLog(QString("[%1] 下载完成").arg(m_ip));
    emit sigDownloadFinished(m_ip, true);

    m_isRunning = false;
}

bool FtpDownloader::connect()
{
    QString host = QString("%1:%2").arg(m_ip).arg(m_port);
    std::string hostStr = host.toStdString();
    int ret = m_ftp.Connect(hostStr.c_str());
    if (ret != 1) {
        emit sigLog(QString("[%1] 连接失败, errno=%2").arg(m_ip).arg(errno));
        return false;
    }
    emit sigLog(QString("[%1] 连接成功").arg(m_ip));
    return true;
}

bool FtpDownloader::login()
{
    std::string userStr = m_user.toStdString();
    std::string passwordStr = m_password.toStdString();
    int ret = m_ftp.Login(userStr.c_str(), passwordStr.c_str());
    if (ret != 1) {
        emit sigLog(QString("[%1] 登录失败, 返回码=%2").arg(m_ip).arg(ret));
        return false;
    }
    emit sigLog(QString("[%1] 登录成功").arg(m_ip));
    return true;
}

void FtpDownloader::logout()
{
    int ret = m_ftp.Quit();
    if (ret != 1) {
        emit sigLog(QString("[%1] 退出失败, 返回码=%2").arg(m_ip).arg(ret));
    }
}

bool FtpDownloader::createLocalDirectory(const QString& path)
{
    if (!m_fileManager->directoryExists(path)) {
        bool ok = m_fileManager->createDirectory(path);
        if (!ok) {
            emit sigLog(QString("[%1] 创建目录失败: %2").arg(m_ip).arg(path));
            return false;
        }
    }
    return true;
}

QStringList FtpDownloader::listRemoteFiles(const QString& dir)
{
    QStringList files;
    std::string dirStr = dir.toStdString();

    int cwdRet = m_ftp.Chdir(dirStr.c_str());
    if (cwdRet != 1) {
        emit sigLog(QString("[%1] 远程路径不存在: %2").arg(m_ip).arg(dir));
        return files;
    }

    QString tmpFileName = QString("tmp_nlst_%1.txt").arg(m_ip).replace('.', '_');
    std::string tmpFileStr = tmpFileName.toStdString();

    int ret = m_ftp.Nlst(const_cast<char*>(tmpFileStr.c_str()), dirStr.c_str());
    if (ret != 1) {
        emit sigLog(QString("[%1] 列出目录失败: %2, 返回码=%3").arg(m_ip).arg(dir).arg(ret));
        return files;
    }

    QFile file(tmpFileName);
    if (!file.open(QIODevice::ReadOnly | QIODevice::Text)) {
        emit sigLog(QString("[%1] 读取临时文件失败").arg(m_ip));
        return files;
    }

    QTextStream in(&file);
    while (!in.atEnd()) {
        QString line = in.readLine().trimmed();
        if (!line.isEmpty()) {
            files.append(line);
        }
    }
    file.close();
    QFile::remove(tmpFileName);

    if (files.isEmpty()) {
        emit sigLog(QString("[%1] 目录为空: %2").arg(m_ip).arg(dir));
    } else {
        emit sigLog(QString("[%1] 目录包含 %2 个文件: %3").arg(m_ip).arg(files.size()).arg(dir));
    }

    return files;
}

bool FtpDownloader::downloadFile(const QString& remotePath, const QString& localPath)
{
    try {
        QFileInfo localFileInfo(localPath);
        QString fileName = localFileInfo.fileName();

        if (fileName.contains("vpu", Qt::CaseInsensitive)) {
            emit sigLog(QString("[%1] 文件包含vpu, 跳过: %2").arg(m_ip).arg(fileName));
            return true;
        }

        if (localFileInfo.exists()) {
            emit sigLog(QString("[%1] 文件已存在, 跳过: %2").arg(m_ip).arg(fileName));
            return true;
        }

        std::string localPathStr = localPath.toStdString();
        std::string remotePathStr = remotePath.toStdString();
        int ret = m_ftp.Get(const_cast<char*>(localPathStr.c_str()),
                            const_cast<char*>(remotePathStr.c_str()),
                            ftplib::transfermode::image);
        if (ret != 1) {
            emit sigLog(QString("[%1] 下载失败: %2, errno=%3").arg(m_ip).arg(fileName).arg(errno));
            return false;
        }

        emit sigLog(QString("[%1] 下载成功: %2").arg(m_ip).arg(fileName));
        emit sigFileDownloaded(m_ip, localPath);
        return true;
    } catch (const std::exception& e) {
        emit sigLog(QString("[%1] 下载异常: %2, 错误: %3").arg(m_ip).arg(localPath).arg(e.what()));
        return false;
    } catch (...) {
        emit sigLog(QString("[%1] 下载未知异常: %2").arg(m_ip).arg(localPath));
        return false;
    }
}

void FtpDownloader::downloadDirectory(const QString& remoteDir, const QString& localDir)
{
    if (!m_isRunning) {
        return;
    }

    try {
        QStringList items = listRemoteFiles(remoteDir);
        if (items.isEmpty()) {
            return;
        }

        for (const QString& item : items) {
            if (!m_isRunning) {
                break;
            }

            QString remoteItemPath = remoteDir;
            if (!remoteDir.endsWith('/')) {
                remoteItemPath += '/';
            }
            remoteItemPath += item;

            QString localItemPath = localDir;
            if (!localDir.endsWith('/')) {
                localItemPath += '/';
            }
            localItemPath += item;

            if (item.contains('.')) {
                downloadFile(remoteItemPath, localItemPath);
            } else {
                if(localItemPath.contains("vpu", Qt::CaseInsensitive)) {
                    continue;
                }
                createLocalDirectory(localItemPath);
                downloadDirectory(remoteItemPath, localItemPath);
            }
        }
    } catch (const std::exception& e) {
        emit sigLog(QString("[%1] 下载目录异常: %2, 错误: %3").arg(m_ip).arg(remoteDir).arg(e.what()));
    } catch (...) {
        emit sigLog(QString("[%1] 下载目录未知异常: %2").arg(m_ip).arg(remoteDir));
    }
}
