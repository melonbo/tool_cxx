#include "sshclient.h"
#include <ssh/sshremoteprocess.h>
#include <ssh/sftpchannel.h>
#include <QTimer>

SshClient::SshClient(QObject *parent)
    : QObject(parent), m_connection(nullptr)
{
    m_params.authenticationType = QSsh::SshConnectionParameters::AuthenticationTypePassword;
    m_params.hostKeyCheckingMode = QSsh::SshHostKeyCheckingNone;
    m_params.options = QSsh::SshIgnoreDefaultProxy;
    m_params.timeout = 30;
}

SshClient::~SshClient()
{
    disconnectFromHost();
    if (m_connection) {
        delete m_connection;
    }
}

bool SshClient::isConnected() const
{
    return m_connection && m_connection->state() == QSsh::SshConnection::Connected;
}

void SshClient::setHost(const QString &host)
{
    m_params.host = host;
}

void SshClient::setPort(int port)
{
    m_params.port = port;
}

void SshClient::setUsername(const QString &username)
{
    m_params.userName = username;
}

void SshClient::setPassword(const QString &password)
{
    m_params.password = password;
}

void SshClient::setTimeout(int timeout)
{
    m_params.timeout = timeout;
}

void SshClient::connectToHost()
{
    if (isConnected()) {
        printf("[DEBUG] SshClient: Already connected, disconnecting first...\n");
        fflush(stdout);
        disconnectFromHost();
    }

    if (m_connection) {
        delete m_connection;
        m_connection = nullptr;
    }

    printf("[DEBUG] SshClient: Creating connection - host: %s, port: %d, username: %s, timeout: %d\n", 
           m_params.host.toUtf8().constData(), m_params.port, 
           m_params.userName.toUtf8().constData(), m_params.timeout);
    fflush(stdout);

    m_connection = new QSsh::SshConnection(m_params);

    connect(m_connection, &QSsh::SshConnection::connected, this, &SshClient::onConnected);
    connect(m_connection, &QSsh::SshConnection::disconnected, this, &SshClient::onDisconnected);
    connect(m_connection, &QSsh::SshConnection::error, this, &SshClient::onError);

    m_connection->connectToHost();

    printf("[DEBUG] SshClient: connectToHost() called, current state: %d\n", m_connection->state());
    fflush(stdout);
}

void SshClient::disconnectFromHost()
{
    if (m_connection) {
        m_connection->disconnectFromHost();
    }
    m_shell.clear();
    m_sftp.clear();
}

void SshClient::executeCommand(const QString &command)
{
    if (!isConnected()) {
        emit commandFinished(-1);
        return;
    }

    QSsh::SshRemoteProcess::Ptr process = m_connection->createRemoteProcess(command.toUtf8());

    connect(process.data(), &QSsh::SshRemoteProcess::started, this, &SshClient::onCommandStarted);
    connect(process.data(), &QSsh::SshRemoteProcess::readyReadStandardOutput, [this, process]() {
        QByteArray output = process->readAllStandardOutput();
        emit commandOutputReady(QString::fromUtf8(output));
    });
    connect(process.data(), &QSsh::SshRemoteProcess::readyReadStandardError, [this, process]() {
        QByteArray error = process->readAllStandardError();
        emit commandErrorReady(QString::fromUtf8(error));
    });
    connect(process.data(), &QSsh::SshRemoteProcess::closed, [this](int exitStatus) {
        emit commandFinished(exitStatus);
    });

    process->start();
}

void SshClient::uploadFile(const QString &localFilePath, const QString &remoteFilePath)
{
    if (!isConnected()) {
        emit uploadFinished(false);
        return;
    }

    if (m_sftp && m_sftp->state() != QSsh::SftpChannel::Closed) {
        m_sftp->closeChannel();
    }

    m_sftp = m_connection->createSftpChannel();
    if (!m_sftp) {
        emit uploadFinished(false);
        return;
    }

    emit uploadStarted();

    connect(m_sftp.data(), &QSsh::SftpChannel::initialized, [this, localFilePath, remoteFilePath]() {
        m_sftp->uploadFile(localFilePath, remoteFilePath, QSsh::SftpOverwriteExisting);
    });

    connect(m_sftp.data(), &QSsh::SftpChannel::finished, [this](QSsh::SftpJobId, const QString &error) {
        emit uploadFinished(error.isEmpty());
        m_sftp->closeChannel();
    });

    connect(m_sftp.data(), &QSsh::SftpChannel::channelError, [this](const QString &) {
        emit uploadFinished(false);
        m_sftp->closeChannel();
    });

    m_sftp->initialize();
}

void SshClient::downloadFile(const QString &remoteFilePath, const QString &localFilePath)
{
    if (!isConnected()) {
        emit downloadFinished(false);
        return;
    }

    if (m_sftp && m_sftp->state() != QSsh::SftpChannel::Closed) {
        m_sftp->closeChannel();
    }

    m_sftp = m_connection->createSftpChannel();
    if (!m_sftp) {
        emit downloadFinished(false);
        return;
    }

    m_downloadJobId = QSsh::SftpInvalidJob;

    emit downloadStarted();

    connect(m_sftp.data(), &QSsh::SftpChannel::initialized, [this, remoteFilePath, localFilePath]() {
        emit sftpInitialized();
        printf("[DEBUG] SFTP initialized, checking file: %s\n", remoteFilePath.toUtf8().constData());
        fflush(stdout);
        m_sftp->statFile(remoteFilePath);
    });

    connect(m_sftp.data(), &QSsh::SftpChannel::fileInfoAvailable, [this, remoteFilePath, localFilePath](QSsh::SftpJobId, const QList<QSsh::SftpFileInfo> &fileInfoList) {
        if (!fileInfoList.isEmpty()) {
            const QSsh::SftpFileInfo &info = fileInfoList.first();
            printf("[DEBUG] File exists, size: %llu bytes\n", info.size);
            fflush(stdout);
            m_downloadJobId = m_sftp->downloadFile(remoteFilePath, localFilePath, QSsh::SftpOverwriteExisting);
            printf("[DEBUG] Download job started, jobId: %d\n", m_downloadJobId);
            fflush(stdout);
        } else {
            printf("[ERROR] File info not available\n");
            fflush(stdout);
            emit downloadFinished(false);
            m_sftp->closeChannel();
        }
    });

    connect(m_sftp.data(), &QSsh::SftpChannel::finished, [this](QSsh::SftpJobId jobId, const QString &error) {
        printf("[DEBUG] SFTP finished, jobId: %d, m_downloadJobId: %d, error: '%s'\n", 
               jobId, m_downloadJobId, error.toUtf8().constData());
        fflush(stdout);
        
        if (m_downloadJobId != QSsh::SftpInvalidJob && jobId == m_downloadJobId) {
            if (!error.isEmpty()) {
                emit sftpError(error);
            }
            emit downloadFinished(error.isEmpty());
            m_sftp->closeChannel();
        }
    });

    connect(m_sftp.data(), &QSsh::SftpChannel::channelError, [this](const QString &error) {
        emit sftpError(error);
        emit downloadFinished(false);
        m_sftp->closeChannel();
    });

    connect(m_sftp.data(), &QSsh::SftpChannel::closed, [this]() {
        m_sftp.clear();
    });

    m_sftp->initialize();
}

void SshClient::onConnected()
{
    printf("[SUCCESS] SshClient: Connection established!\n");
    fflush(stdout);
    emit connected();
}

void SshClient::onDisconnected()
{
    printf("[DEBUG] SshClient: Connection disconnected\n");
    fflush(stdout);
    emit disconnected();
}

void SshClient::onError(QSsh::SshError error)
{
    printf("[ERROR] SshClient: Connection error occurred, error code: %d\n", error);
    fflush(stdout);
    emit connectionError(error);
}

void SshClient::onCommandStarted()
{
    emit commandStarted();
}

void SshClient::onCommandOutputReady()
{
    if (m_shell) {
        QByteArray output = m_shell->readAllStandardOutput();
        emit commandOutputReady(QString::fromUtf8(output));
    }
}

void SshClient::onCommandErrorReady()
{
    if (m_shell) {
        QByteArray error = m_shell->readAllStandardError();
        emit commandErrorReady(QString::fromUtf8(error));
    }
}

void SshClient::onCommandFinished(int exitStatus)
{
    emit commandFinished(exitStatus);
    m_shell.clear();
}