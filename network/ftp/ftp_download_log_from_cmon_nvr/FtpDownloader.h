#ifndef FTPDOWNLOADER_H
#define FTPDOWNLOADER_H

#include <QObject>
#include <QString>
#include <QStringList>
#include <QThread>
#include "ftplib.h"
#include "FileManager.h"

class FtpDownloader : public QThread
{
    Q_OBJECT
public:
    explicit FtpDownloader(QObject *parent = nullptr);
    ~FtpDownloader();

    void setServerInfo(const QString& ip, const QString& user, const QString& password, int port = 21);
    void setRemotePaths(const QStringList& paths);
    void setLocalBasePath(const QString& path);

    void startDownload();
    void stopDownload();

signals:
    void sigLog(QString log);
    void sigDownloadProgress(QString ip, int progress);
    void sigDownloadFinished(QString ip, bool success);
    void sigFileDownloaded(QString ip, QString filePath);

protected:
    void run() override;

private:
    bool connect();
    bool login();
    void logout();
    void downloadDirectory(const QString& remoteDir, const QString& localDir);
    QStringList listRemoteFiles(const QString& dir);
    bool downloadFile(const QString& remotePath, const QString& localPath);
    bool createLocalDirectory(const QString& path);

    ftplib m_ftp;
    QString m_ip;
    QString m_user;
    QString m_password;
    int m_port;
    QStringList m_remotePaths;
    QString m_localBasePath;
    QString m_localServerPath;
    bool m_isRunning;
    FileManager* m_fileManager;
};

#endif // FTPDOWNLOADER_H