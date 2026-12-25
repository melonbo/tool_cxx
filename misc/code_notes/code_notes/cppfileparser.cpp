#include "cppfileparser.h"
#include <QDebug>
#include <QFile>
#include <QTextStream>

CppFileParser::CppFileParser()
    : m_parseSuccess(false)
{
}

bool CppFileParser::parseFile(const QString &filePath)
{
    // 清空之前的解析结果
    m_blocks.clear();
    m_parseSuccess = false;
    
    // 读取文件内容
    if (!readFile(filePath)) {
        return false;
    }

    parseNamespace();

    // 解析文件内容
    parseContent();
    
    return m_parseSuccess;
}

QVector<stCodeBlock> CppFileParser::getBlocks() const
{
    return m_blocks;
}

bool CppFileParser::parseSuccess() const
{
    return m_parseSuccess;
}

bool CppFileParser::readFile(const QString &filePath)
{
    QFile file(filePath);
    if (!file.open(QIODevice::ReadOnly | QIODevice::Text)) {
        return false;
    }
    
    QTextStream in(&file);
    m_fileContent = in.readAll();
    m_lines = m_fileContent.split('\n');
    
    file.close();
    return true;
}

void CppFileParser::parseNamespace()
{
    int inNamespace = 0;
    int braceCount = 0;
    bool inMultiLineComment = false;
    set_namespace_line.clear();
    for (int currentLine = 0; currentLine < m_lines.size(); currentLine++) {
        QString line = m_lines[currentLine];
        QString line_tmp = line.trimmed();

        // 处理多行注释
        if (inMultiLineComment) {
            if (line_tmp.contains("*/")) {
                inMultiLineComment = false;
            }
            continue;
        }

        // // 检查单行注释
        if (line_tmp.startsWith("//")) {
            continue; // 跳过该行剩余部分
        }

        // 检查多行注释开始
        if (line_tmp.startsWith("/*") and !line_tmp.contains("*/")) {
            inMultiLineComment = true;
            continue;
        }

        if(line.contains("namespace") and !line.contains("//")){
            inNamespace += 1;
            qDebug() << "find namespace " << inNamespace;
        }

        if(inNamespace > 0){
            if(line.contains("{")){
                qDebug("find { at %d, %d, %d", currentLine+1, braceCount, inNamespace);
                if( braceCount<inNamespace){
                    set_namespace_line.insert(currentLine);
                    qDebug() << "namespace insert " << currentLine;
                }
                braceCount += 1;
            }

            if(line.contains("}")){
                qDebug("find } at %d, %d, %d", currentLine+1, braceCount, inNamespace);
                braceCount -= 1;
                if(braceCount == inNamespace-1){
                    inNamespace -= 1;
                    set_namespace_line.insert(currentLine);
                    qDebug() << "namespace insert " << currentLine;
                }
            }
        }
    }
    qDebug() << "namespace block  " << set_namespace_line;
}

void CppFileParser::parseContent()
{
    int braceCount = 0;
    bool inString = false;
    bool escapeNext = false;
    bool inMultiLineComment = false;
    
    // 当前块的起始行
    int currentBlockStartLine = 0;
    
    for (int currentLine = 0; currentLine < m_lines.size(); currentLine++) {
        QString line = m_lines[currentLine];
        if(currentBlockStartLine == currentLine && line.isEmpty())
            currentBlockStartLine += 1;
        // if(currentLine < 500)
        //     qDebug("line %03d, braceCount %02d, inString %d, escapeNext%d, inMultiLineComment %d", currentLine+1, braceCount, inString, escapeNext, inMultiLineComment);
        for (int pos = 0; pos < line.length(); pos++) {
            QChar c = line[pos];
            
            // 处理转义字符
            if (escapeNext) {
                escapeNext = false;
                continue;
            }
            
            // 检查字符串
            // if (c == '"' || c == '\'') {
            //     // 只有不在注释中才处理字符串
            //     if (!inMultiLineComment) {
            //         // 检查是否在字符串中
            //         if (isInString(line, pos)) {
            //             inString = !inString;
            //         }
            //     }
            //     continue;
            // }
            
            // 处理多行注释
            if (inMultiLineComment) {
                if (c == '*' && pos + 1 < line.length() && line[pos + 1] == '/') {
                    inMultiLineComment = false;
                    pos++; // 跳过 '/' 字符
                }
                continue;
            }
            
            // 检查单行注释
            if (c == '/' && pos + 1 < line.length() && line[pos + 1] == '/') {
                break; // 跳过该行剩余部分
            }
            
            // 检查多行注释开始
            if (c == '/' && pos + 1 < line.length() && line[pos + 1] == '*') {
                inMultiLineComment = true;
                pos++; // 跳过 '*' 字符
                continue;
            }
            
            // 只在非字符串和非注释中处理大括号
            if (!inString && !inMultiLineComment) {
                if (c == '{') {
                    if (braceCount == 0) {
                        // 开始新块
                        //currentBlockStartLine = currentLine;
                    }

                    if(set_namespace_line.find(currentLine)==set_namespace_line.end())
                        braceCount++;
                    else
                        continue;

                    if(currentLine < 5000)
                        qDebug("find { at %d, %d", currentLine+1, braceCount);
                } else if (c == '}') {
                    if(set_namespace_line.find(currentLine)==set_namespace_line.end())
                        braceCount--;
                    else
                        continue;

                    if(currentLine < 5000)
                        qDebug("find } at %d, %d", currentLine+1, braceCount);
                    if (braceCount == 0) {
                        //过滤特殊的行
                        int count = line.count('{') + line.count('}');
                        if(count > 1) continue;
                        // 块结束，添加到列表
                        stCodeBlock block;
                        block.startLine = currentBlockStartLine;
                        block.endLine = currentLine;
                        currentBlockStartLine = currentLine + 1;
                        // 收集块内容
                        QStringList blockContent;
                        for (int i = block.startLine; i <= block.endLine; i++) {
                            blockContent.append(m_lines[i]);
                        }
                        block.code = blockContent.join('\n');
                        
                        m_blocks.append(block);
                    }
                }
            }
        }
    }
    
    m_parseSuccess = true;
}

bool CppFileParser::isInString(const QString &line, int position)
{
    // 检查当前位置是否在字符串中
    bool inString = false;
    bool escapeNext = false;
    
    for (int i = 0; i < position; i++) {
        QChar c = line[i];
        
        if (escapeNext) {
            escapeNext = false;
            continue;
        }
        
        if (c == '\\') {
            escapeNext = true;
            continue;
        }
        
        if (c == '"' || c == '\'') {
            inString = !inString;
        }
    }
    
    return inString;
}
