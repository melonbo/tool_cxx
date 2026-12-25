#ifndef PYFILEPARSER_H
#define PYFILEPARSER_H

#include <QString>
#include <QVector>
#include <QStringList>
#include "common.h"

// Python文件解析器类
class PyFileParser {
public:
    PyFileParser();
    
    // 解析Python文件并按类或函数分割
    bool parseFile(const QString &filePath);
    
    // 获取所有分割块
    QVector<stCodeBlock> getBlocks() const;
    
    // 检查解析是否成功
    bool parseSuccess() const;
    
private:
    // 读取文件内容
    bool readFile(const QString &filePath);
    
    // 解析文件内容，按类或函数分割
    void parseContent();

    QString m_fileContent;           // 文件内容
    QStringList m_lines;             // 按行分割的文件内容
    QVector<stCodeBlock> m_blocks;      // 分割得到的块列表
    bool m_parseSuccess;             // 解析是否成功
};

#endif // PYFILEPARSER_H