#ifndef DATABASEHANDLER_H
#define DATABASEHANDLER_H

#include <QObject>
#include <QSqlDatabase>
#include <QSqlQuery>
#include <QSqlError>
#include <QDebug>
#include <QString>
#include <QVector>
#include "common.h"

class DatabaseHandler : public QObject
{
    Q_OBJECT
public:
    explicit DatabaseHandler(QObject *parent = nullptr);
    ~DatabaseHandler();

    // 初始化数据库
    bool initDatabase(QString path);

    // 保存代码块到数据库
    bool saveCodeBlock(const stCodeBlock &block);

    // 保存多个代码块到数据库
    bool saveCodeBlocks(const QVector<stCodeBlock> &blocks);

    // 获取所有代码块
    QVector<stCodeBlock> getAllCodeBlocks();

    // 根据ID获取代码块
    stCodeBlock getCodeBlockById(int id);

    // 清空所有数据
    bool clearAllData();

    // 获取数据库错误信息
    QString getLastError() const;

private:
    // 创建表
    bool createTable();

    // 检查数据库连接
    bool checkConnection();

    // 数据库对象
    QSqlDatabase m_database;
    // 最后一次错误信息
    QString m_lastError;

    // 工作路径
    QString m_path;
};

#endif // DATABASEHANDLER_H
