#ifndef HTMLFILEPARSER_H
#define HTMLFILEPARSER_H

#include <QString>
#include <QVector>
#include <QStringList>

// HTML块信息结构体
struct HtmlBlock {
    QString content;        // 块内容
    QString type;           // 块类型："code"或"explain"
    QString id;             // 块ID，用于匹配左右两侧的块
    int startLine;          // 起始行号
    int endLine;            // 结束行号
};

// HTML文件解析器类
class HtmlFileParser {
public:
    HtmlFileParser();
    
    // 解析HTML文件并提取代码段和解释段
    bool parseFile(const QString &filePath);
    
    // 获取所有代码块
    QVector<QString> getCodeBlocks() const;
    
    // 获取所有解释块
    QVector<QString> getExplainBlocks() const;
    
    // 检查解析是否成功
    bool parseSuccess() const;
    
private:
    // 读取文件内容
    bool readFile(const QString &filePath);
    
    // 解析文件内容，提取代码段和解释段
    void parseContent();
    
    QString m_fileContent;           // 文件内容
    QStringList m_lines;             // 按行分割的文件内容
    QVector<QString> m_codeBlocks; // 代码块列表
    QVector<QString> m_explainBlocks; // 解释块列表
    bool m_parseSuccess;             // 解析是否成功
};

#endif // HTMLFILEPARSER_H
