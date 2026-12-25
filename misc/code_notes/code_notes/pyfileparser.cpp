#include "pyfileparser.h"
#include <QDebug>
#include <QFile>
#include <QTextStream>
#include <QRegularExpression>

PyFileParser::PyFileParser()
    : m_parseSuccess(false)
{
}

bool PyFileParser::parseFile(const QString &filePath)
{
    // 清空之前的解析结果
    m_blocks.clear();
    m_parseSuccess = false;
    
    // 读取文件内容
    if (!readFile(filePath)) {
        return false;
    }

    // 解析文件内容
    parseContent();
    
    return m_parseSuccess;
}

QVector<stCodeBlock> PyFileParser::getBlocks() const
{
    return m_blocks;
}

bool PyFileParser::parseSuccess() const
{
    return m_parseSuccess;
}

bool PyFileParser::readFile(const QString &filePath)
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

void PyFileParser::parseContent()
{
    int line_start = 0;
    int line_end = 0;

    for (int currentLine = 0; currentLine < m_lines.size(); currentLine++){
        QString line = m_lines[currentLine];
        if(line.startsWith("class ") || line.startsWith("def ") || line.startsWith("if __name__") || (currentLine == m_lines.size()-1)){
            if(currentLine == 0)
                continue;

            if(currentLine == m_lines.size()-1)
                line_end = currentLine;
            else
                line_end = currentLine - 1;

            stCodeBlock block;
            block.startLine = line_start;
            block.endLine = line_end;

            QStringList blockContent;
            for (int i = block.startLine; i <= block.endLine; i++) {
                blockContent.append(m_lines[i]);
            }
            block.code = blockContent.join('\n');

            m_blocks.append(block);

            line_start = currentLine;
        }
    }

    m_parseSuccess = true;
}
