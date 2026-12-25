#ifndef COMMON_H
#define COMMON_H

#include <QString>
#include <QVector>

// 代码块结构体，用于存储代码段信息
// struct stCodeBlock {
//     QString content;        // 块内容
//     QString comment;        // 注释段
//     int startLine;          // 起始行号
//     int endLine;            // 结束行号
// };

// 代码块结构体，用于与数据库交互
struct stCodeBlock {
    int id;          // 数据库ID
    int startLine;   // 代码段开始行
    int endLine;     // 代码段结束行
    QString code;    // 代码段
    QString comment; // 注释段
};

#endif // COMMON_H
