#ifndef CONFIGMANAGER_H
#define CONFIGMANAGER_H

#include <QObject>
#include <QString>
#include <QSettings>

class ConfigManager : public QObject
{
    Q_OBJECT
public:
    static ConfigManager* instance();

    QString getFtpUser() const;
    void setFtpUser(const QString& user);

    QString getFtpPassword() const;
    void setFtpPassword(const QString& password);

    int getFtpPort() const;
    void setFtpPort(int port);

    QString getRemotePath() const;
    void setRemotePath(const QString& path);

    QString getLocalPath() const;
    void setLocalPath(const QString& path);

    QStringList getServerList() const;
    void setServerList(const QStringList& list);

    QString getFtpAddr() const;
    void setFtpAddr(const QString& addr);

    void load();
    void save();

private:
    explicit ConfigManager(QObject *parent = nullptr);
    ~ConfigManager();

    static ConfigManager* m_instance;
    QSettings* m_settings;

    QString m_ftpUser;
    QString m_ftpPassword;
    int m_ftpPort;
    QString m_remotePath;
    QString m_localPath;
    QStringList m_serverList;
    QString m_ftpAddr;
};

#endif // CONFIGMANAGER_H