#include "databasehandler.h"

DatabaseHandler::DatabaseHandler(QObject *parent) : QObject(parent)
{
}

DatabaseHandler::~DatabaseHandler()
{
    // 关闭数据库连接
    if (m_database.isOpen()) {
        m_database.close();
    }
}

bool DatabaseHandler::initDatabase(QString path)
{
    m_path = path;

    // 设置数据库类型为 SQLite
    m_database = QSqlDatabase::addDatabase("QSQLITE");
    // 设置数据库文件名
    m_database.setDatabaseName(m_path);

    // 打开数据库
    if (!m_database.open()) {
        m_lastError = m_database.lastError().text();
        qDebug() << "Failed to open database:" << m_lastError;
        return false;
    }

    // 创建表
    if (!createTable()) {
        return false;
    }

    return true;
}

bool DatabaseHandler::createTable()
{
    if (!checkConnection()) {
        return false;
    }

    // 创建代码块表
    QString createTableQuery = R"(
    CREATE TABLE IF NOT EXISTS code_blocks (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        start_line INTEGER NOT NULL,
        end_line INTEGER NOT NULL,
        code TEXT NOT NULL,
        comment TEXT DEFAULT ''
    )
)";

    QSqlQuery query;
    if (!query.exec(createTableQuery)) {
        m_lastError = query.lastError().text();
        qDebug() << "Failed to create table:" << m_lastError;
        return false;
    }

    return true;
}

bool DatabaseHandler::saveCodeBlock(const stCodeBlock &block)
{
    if (!checkConnection()) {
        return false;
    }

    // 检查是否已存在相同ID的代码块
    if (block.id > 0) {
        // 如果ID大于0，更新记录
        QSqlQuery updateQuery;
        updateQuery.prepare("UPDATE code_blocks SET start_line = :start_line, end_line = :end_line, code = :code, comment = :comment WHERE id = :id");
        updateQuery.bindValue(":start_line", block.startLine);
        updateQuery.bindValue(":end_line", block.endLine);
        updateQuery.bindValue(":code", block.code);
        updateQuery.bindValue(":comment", block.code);
        updateQuery.bindValue(":id", block.id);

        if (!updateQuery.exec()) {
            m_lastError = updateQuery.lastError().text();
            qDebug() << "Failed to update code block:" << m_lastError;
            return false;
        }
    } else {
        // 如果ID为0或负数，插入新记录
        QSqlQuery insertQuery;
        insertQuery.prepare("INSERT INTO code_blocks (start_line, end_line, code, comment) VALUES (:start_line, :end_line, :code, :comment)");
        insertQuery.bindValue(":start_line", block.startLine);
        insertQuery.bindValue(":end_line", block.endLine);
        insertQuery.bindValue(":code", block.code);
        insertQuery.bindValue(":comment", block.code);

        if (!insertQuery.exec()) {
            m_lastError = insertQuery.lastError().text();
            qDebug() << "Failed to insert code block:" << m_lastError;
            return false;
        }
    }

    return true;
}

bool DatabaseHandler::saveCodeBlocks(const QVector<stCodeBlock> &blocks)
{
    if (!checkConnection()) {
        return false;
    }

    // 开始事务
    if (!m_database.transaction()) {
        m_lastError = m_database.lastError().text();
        qDebug() << "Failed to start transaction:" << m_lastError;
        return false;
    }

    // 先清空表
    QSqlQuery clearQuery;
    if (!clearQuery.exec("DELETE FROM code_blocks")) {
        m_lastError = clearQuery.lastError().text();
        qDebug() << "Failed to clear table:" << m_lastError;
        m_database.rollback();
        return false;
    }

    // 重置自增主键的序列值
    QSqlQuery resetQuery;
    if (!resetQuery.exec("DELETE FROM sqlite_sequence WHERE name='code_blocks'")) {
        // 另一种方法是使用 UPDATE：UPDATE sqlite_sequence SET seq=0 WHERE name='code_blocks'
        m_lastError = resetQuery.lastError().text();
        qDebug() << "Failed to reset auto-increment:" << m_lastError;
        m_database.rollback();
        return false;
    }

    // 插入所有代码块
    for (const stCodeBlock &block : blocks) {
        // 插入新记录，ID由数据库自动生成
         QSqlQuery insertQuery;
         insertQuery.prepare("INSERT INTO code_blocks (start_line, end_line, code, comment) VALUES (:start_line, :end_line, :code, :comment)");
         insertQuery.bindValue(":start_line", block.startLine);
         insertQuery.bindValue(":end_line", block.endLine);
         insertQuery.bindValue(":code", block.code);
         insertQuery.bindValue(":comment", block.comment);

        if (!insertQuery.exec()) {
            m_lastError = insertQuery.lastError().text();
            qDebug() << "Failed to insert code block:" << m_lastError;
            m_database.rollback();
            return false;
        }
    }

    // 提交事务
    if (!m_database.commit()) {
        m_lastError = m_database.lastError().text();
        qDebug() << "Failed to commit transaction:" << m_lastError;
        m_database.rollback();
        return false;
    }

    return true;
}

QVector<stCodeBlock> DatabaseHandler::getAllCodeBlocks()
{
    QVector<stCodeBlock> blocks;

    if (!checkConnection()) {
        return blocks;
    }

    QSqlQuery query;
    query.exec("SELECT id, start_line, end_line, code, comment FROM code_blocks ORDER BY id");

    while (query.next()) {
        stCodeBlock block;
        block.id = query.value("id").toInt();
        block.startLine = query.value("start_line").toInt();
        block.endLine = query.value("end_line").toInt();
        block.code = query.value("code").toString();
        block.comment = query.value("comment").toString();
        blocks.append(block);
    }

    return blocks;
}

stCodeBlock DatabaseHandler::getCodeBlockById(int id)
{
    stCodeBlock block;
    block.id = -1;

    if (!checkConnection()) {
        return block;
    }

    QSqlQuery query;
    query.prepare("SELECT id, start_line, end_line, code, comment FROM code_blocks WHERE id = :id");
    query.bindValue(":id", id);

    if (query.exec()) {
        if (query.next()) {
            block.id = query.value("id").toInt();
            block.startLine = query.value("start_line").toInt();
            block.endLine = query.value("end_line").toInt();
            block.code = query.value("code").toString();
            block.code = query.value("comment").toString();
        }
    } else {
        m_lastError = query.lastError().text();
        qDebug() << "Failed to get code block by id:" << m_lastError;
    }

    return block;
}

bool DatabaseHandler::clearAllData()
{
    if (!checkConnection()) {
        return false;
    }

    // 清空表
    QSqlQuery query;
    if (!query.exec("DELETE FROM code_blocks")) {
        m_lastError = query.lastError().text();
        qDebug() << "Failed to clear all data:" << m_lastError;
        return false;
    }

    return true;
}

QString DatabaseHandler::getLastError() const
{
    return m_lastError;
}

bool DatabaseHandler::checkConnection()
{
    if (!m_database.isOpen()) {
        m_lastError = "Database connection is not open";
        qDebug() << m_lastError;
        return false;
    }

    return true;
}
