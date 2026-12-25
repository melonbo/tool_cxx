#include "FileManager.h"
#include <QDir>
#include <QDateTime>

FileManager::FileManager(QObject *parent) : QObject(parent)
{
}

bool FileManager::createDirectory(const QString& path)
{
    QDir dir;
    return dir.mkpath(path);
}

bool FileManager::directoryExists(const QString& path)
{
    QDir dir(path);
    return dir.exists();
}

bool FileManager::fileExists(const QString& path)
{
    QFileInfo fileInfo(path);
    return fileInfo.exists();
}

QString FileManager::getFileSize(const QString& path)
{
    QFileInfo fileInfo(path);
    if (!fileInfo.exists()) {
        return "0";
    }

    qint64 size = fileInfo.size();
    if (size < 1024) {
        return QString("%1 B").arg(size);
    } else if (size < 1024 * 1024) {
        return QString("%1 KB").arg(size / 1024.0, 0, 'f', 2);
    } else if (size < 1024 * 1024 * 1024) {
        return QString("%1 MB").arg(size / (1024.0 * 1024), 0, 'f', 2);
    } else {
        return QString("%1 GB").arg(size / (1024.0 * 1024 * 1024), 0, 'f', 2);
    }
}

QString FileManager::getFileLastModified(const QString& path)
{
    QFileInfo fileInfo(path);
    if (!fileInfo.exists()) {
        return "";
    }
    return fileInfo.lastModified().toString("yyyy-MM-dd HH:mm:ss");
}

QString FileManager::generateLocalPath(const QString& basePath, const QString& serverIp, const QString& remoteFilePath, const QString& remoteBasePath)
{
    QString relativePath = remoteFilePath;
    if (relativePath.startsWith(remoteBasePath)) {
        relativePath = relativePath.mid(remoteBasePath.length());
    }

    while (relativePath.startsWith('/')) {
        relativePath.remove(0, 1);
    }

    QDir baseDir(basePath);
    QString serverDir = baseDir.filePath(serverIp);
    QString localPath = QDir(serverDir).filePath(relativePath);

    return localPath;
}

QString FileManager::getServerDirectory(const QString& basePath, const QString& serverIp)
{
    QDir baseDir(basePath);
    return baseDir.filePath(serverIp);
}

bool FileManager::removeFile(const QString& path)
{
    QFile file(path);
    return file.remove();
}

bool FileManager::removeDirectory(const QString& path)
{
    QDir dir(path);
    return dir.removeRecursively();
}