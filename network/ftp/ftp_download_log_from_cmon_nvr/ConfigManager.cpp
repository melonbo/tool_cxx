#include "ConfigManager.h"

ConfigManager* ConfigManager::m_instance = nullptr;

static const QString DEFAULT_FTP_ADDR = "172.16.42.1 172.16.42.121 172.16.43.21 172.16.43.41 172.16.43.61 172.16.43.81 172.16.43.101 172.16.43.121";

ConfigManager::ConfigManager(QObject *parent) : QObject(parent)
{
    m_settings = new QSettings(QSettings::IniFormat, QSettings::UserScope,
                               "CMON", "FtpDownload", this);
    m_ftpPort = 21;
    m_ftpAddr = DEFAULT_FTP_ADDR;
}

ConfigManager::~ConfigManager()
{
}

ConfigManager* ConfigManager::instance()
{
    if (!m_instance) {
        m_instance = new ConfigManager();
    }
    return m_instance;
}

void ConfigManager::load()
{
    m_ftpUser = m_settings->value("FTP/User", "root").toString();
    if (m_ftpUser.isEmpty()) {
        m_ftpUser = "root";
    }
    m_ftpPassword = m_settings->value("FTP/Password", "12345").toString();
    if (m_ftpPassword.isEmpty()) {
        m_ftpPassword = "12345";
    }
    m_ftpPort = m_settings->value("FTP/Port", 21).toInt();

    m_remotePath = m_settings->value("FTP/RemotePath", "/dev/shm /home/root/app/video/disk1/log /home/root/app/video/disk1/logs /userdata/log").toString();

    m_localPath = m_settings->value("FTP/LocalPath", "").toString();

    //m_serverList = m_settings->value("FTP/ServerList", QStringList()).toStringList();

//    if (m_settings->contains("FTP/FtpAddr")) {
//        m_ftpAddr = m_settings->value("FTP/FtpAddr").toString();
//    } else {
//        m_ftpAddr = DEFAULT_FTP_ADDR;
//    }
}

void ConfigManager::save()
{
    m_settings->setValue("FTP/User", m_ftpUser);
    m_settings->setValue("FTP/Password", m_ftpPassword);
    m_settings->setValue("FTP/Port", m_ftpPort);
    m_settings->setValue("FTP/LocalPath", m_localPath);
    m_settings->setValue("FTP/ServerList", m_serverList);
//    m_settings->setValue("FTP/FtpAddr", m_ftpAddr);
    m_settings->sync();
}

QString ConfigManager::getFtpUser() const
{
    return m_ftpUser;
}

void ConfigManager::setFtpUser(const QString& user)
{
    m_ftpUser = user;
}

QString ConfigManager::getFtpPassword() const
{
    return m_ftpPassword;
}

void ConfigManager::setFtpPassword(const QString& password)
{
    m_ftpPassword = password;
}

int ConfigManager::getFtpPort() const
{
    return m_ftpPort;
}

void ConfigManager::setFtpPort(int port)
{
    m_ftpPort = port;
}

QString ConfigManager::getRemotePath() const
{
    return m_remotePath;
}

void ConfigManager::setRemotePath(const QString& path)
{
    m_remotePath = path;
}

QString ConfigManager::getLocalPath() const
{
    return m_localPath;
}

void ConfigManager::setLocalPath(const QString& path)
{
    m_localPath = path;
}

QStringList ConfigManager::getServerList() const
{
    return m_serverList;
}

void ConfigManager::setServerList(const QStringList& list)
{
    m_serverList = list;
}

QString ConfigManager::getFtpAddr() const
{
    return m_ftpAddr;
}

void ConfigManager::setFtpAddr(const QString& addr)
{
    m_ftpAddr = addr;
}
