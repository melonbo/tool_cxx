#ifndef SSHCLIENT_H
#define SSHCLIENT_H

#include <QObject>
#include <ssh/sshconnection.h>
#include <ssh/sshremoteprocess.h>
#include <ssh/sftpchannel.h>
#include <QSharedPointer>

class SshClient : public QObject
{
    Q_OBJECT
public:
    explicit SshClient(QObject *parent = nullptr);
    ~SshClient();

    bool isConnected() const;

public slots:
    void setHost(const QString &host);
    void setPort(int port);
    void setUsername(const QString &username);
    void setPassword(const QString &password);
    void setTimeout(int timeout);

    void connectToHost();
    void disconnectFromHost();
    void executeCommand(const QString &command);
    void uploadFile(const QString &localFilePath, const QString &remoteFilePath);
    void downloadFile(const QString &remoteFilePath, const QString &localFilePath);

signals:
    void connected();
    void disconnected();
    void connectionError(QSsh::SshError error);
    
    void sftpInitialized();
    void sftpError(const QString &error);

    void commandStarted();
    void commandOutputReady(const QString &output);
    void commandErrorReady(const QString &error);
    void commandFinished(int exitStatus);

    void uploadStarted();
    void uploadProgress(qint64 bytesSent, qint64 bytesTotal);
    void uploadFinished(bool success);

    void downloadStarted();
    void downloadProgress(qint64 bytesReceived, qint64 bytesTotal);
    void downloadFinished(bool success);

private slots:
    void onConnected();
    void onDisconnected();
    void onError(QSsh::SshError error);
    void onCommandStarted();
    void onCommandOutputReady();
    void onCommandErrorReady();
    void onCommandFinished(int exitStatus);

private:
    QSsh::SshConnection *m_connection;
    QSsh::SshConnectionParameters m_params;
    QSharedPointer<QSsh::SshRemoteProcess> m_shell;
    QSsh::SftpChannel::Ptr m_sftp;
    QSsh::SftpJobId m_downloadJobId;
};

#endif // SSHCLIENT_H