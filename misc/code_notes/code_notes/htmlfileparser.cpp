#include "htmlfileparser.h"
#include <QDebug>
#include <QFile>
#include <QTextStream>
#include <QRegularExpression>

HtmlFileParser::HtmlFileParser()
    : m_parseSuccess(false)
{
}

bool HtmlFileParser::parseFile(const QString &filePath)
{
    // 清空之前的解析结果
    m_codeBlocks.clear();
    m_explainBlocks.clear();
    m_parseSuccess = false;
    
    // 读取文件内容
    if (!readFile(filePath)) {
        return false;
    }
    
    // 解析文件内容
    parseContent();
    
    return m_parseSuccess;
}

QVector<QString> HtmlFileParser::getCodeBlocks() const
{
    return m_codeBlocks;
}

QVector<QString> HtmlFileParser::getExplainBlocks() const
{
    return m_explainBlocks;
}

bool HtmlFileParser::parseSuccess() const
{
    return m_parseSuccess;
}

bool HtmlFileParser::readFile(const QString &filePath)
{
    QFile file(filePath);
    if (!file.open(QIODevice::ReadOnly | QIODevice::Text)) {
        qDebug() << "Failed to open file:" << filePath;
        return false;
    }
    
    QTextStream in(&file);
    m_fileContent = in.readAll();
    m_lines = m_fileContent.split('\n');
    
    file.close();
    return true;
}

void HtmlFileParser::parseContent()
{
    int index_start = m_fileContent.indexOf("block1 : ");
    int index_end = m_fileContent.indexOf("const blockExplainContents");
    QString blockCodeContents = m_fileContent.mid(index_start, index_end-index_start);
//    qDebug() << blockCodeContents;
//    qDebug() << "================" << index_start << "  " << index_end;

    QString to_end = m_fileContent.mid(index_end);
    index_start = to_end.indexOf("block1 : ");
    index_end = to_end.indexOf("const blockCodeContentsSize");
    QString blockExplainContents = to_end.mid(index_start, index_end-index_start);
//    qDebug() << blockExplainContents;
//    qDebug() << "================" << index_start << "  " << index_end;

    QString index_string;
    int index = 0;
    while(true){
        index_string = QString("block%1 : `### block %1").arg(index+1);
        if(!blockCodeContents.contains(index_string) && !to_end.contains(index_string))
        {
            break;
        }
        index += 1;
    }

    qDebug() << "find blocks " << index;
    QString block_content;
    for(int i=1; i<index; i++)
    {
        index_string = QString("### block %1 :").arg(i);
        index_start = blockCodeContents.indexOf(index_string);
        index_string = QString("block2 : `### block %1").arg(i+1);
        index_end = blockCodeContents.indexOf(index_string);
        block_content = blockCodeContents.mid(index_start, index_end-index_start);
        block_content.chop(3);
//        qDebug() << block_content;
        m_codeBlocks.append(block_content);

        index_string = QString("### block %1").arg(i);
        index_start = blockExplainContents.indexOf(index_string);
        index_string = QString("block%1 : `### block %1").arg(i+1);
        index_end = blockExplainContents.indexOf(index_string);
        block_content = blockExplainContents.mid(index_start, index_end-index_start);
        block_content.chop(3);
//        qDebug() << block_content;
        m_explainBlocks.append(block_content);
    }

    index_string = QString("### block %1").arg(index);
    index_start = blockCodeContents.indexOf(index_string);
    to_end = blockCodeContents.mid(index_start);
    index_string = QString("`\n        };");
    index_end = blockCodeContents.indexOf(index_string);
    block_content = blockCodeContents.mid(index_start, index_end-index_start);
//    qDebug() << block_content;
    m_codeBlocks.append(block_content);

    index_string = QString("### block %1").arg(index);
    index_start = blockExplainContents.indexOf(index_string);
    to_end = blockExplainContents.mid(index_start);
    index_string = QString("`\n        };");
    index_end = blockExplainContents.indexOf(index_string);
    block_content = blockExplainContents.mid(index_start, index_end-index_start);
//    qDebug() << block_content;
    m_explainBlocks.append(block_content);
    
    // 如果成功提取到块，则解析成功
    if (!m_codeBlocks.isEmpty() || !m_explainBlocks.isEmpty()) {
        m_parseSuccess = true;
    }
    
}
