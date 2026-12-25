#ifndef FILEMANAGER_H
#define FILEMANAGER_H

#include <QObject>
#include <QString>
#include <QFileInfo>

class FileManager : public QObject
{
    Q_OBJECT
public:
    explicit FileManager(QObject *parent = nullptr);

    bool createDirectory(const QString& path);
    bool directoryExists(const QString& path);
    bool fileExists(const QString& path);
    QString getFileSize(const QString& path);
    QString getFileLastModified(const QString& path);

    QString generateLocalPath(const QString& basePath, const QString& serverIp, const QString& remoteFilePath, const QString& remoteBasePath);
    QString getServerDirectory(const QString& basePath, const QString& serverIp);

    bool removeFile(const QString& path);
    bool removeDirectory(const QString& path);
};

#endif // FILEMANAGER_H