#ifndef CPPFILEPARSER_H
#define CPPFILEPARSER_H

#include <QString>
#include <QVector>
#include <QStringList>
#include <unordered_set>
#include "common.h"

// C++文件解析器类
class CppFileParser {
public:
    CppFileParser();
    
    // 解析C++文件并按大括号分割
    bool parseFile(const QString &filePath);
    
    // 获取所有分割块
    QVector<stCodeBlock> getBlocks() const;
    
    // 检查解析是否成功
    bool parseSuccess() const;
    
private:
    // 读取文件内容
    bool readFile(const QString &filePath);
    
    // 解析文件内容，按大括号分割
    void parseContent();

    void parseNamespace();
    
    // 检查指定位置是否在字符串中
    bool isInString(const QString &line, int position);
    
    // 检查指定位置是否在注释中
    bool isInComment(const QString &line, int position, bool &inMultiLineComment);
    
    QString m_fileContent;           // 文件内容
    QStringList m_lines;             // 按行分割的文件内容
    QVector<stCodeBlock> m_blocks;      // 分割得到的块列表
    bool m_parseSuccess;             // 解析是否成功
    std::unordered_set<int>set_namespace_line;
};

#endif // CPPFILEPARSER_H
