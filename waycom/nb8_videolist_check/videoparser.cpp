#include "videoparser.h"
#include <QFile>
#include <QTextStream>
#include <QDebug>
#include <QDate>

VideoParser::VideoParser(QObject *parent) : QObject(parent)
{
}

void VideoParser::parseFile(const QString &filePath)
{
    uint64_t size[MAX_CHANNEL] = {0};
    int seconds[MAX_CHANNEL] = {0};
    int day_count[MAX_CHANNEL] = {0};
    float bps[MAX_CHANNEL] = {0.0f};
    year_now = QDate::currentDate().year();

    QFile f(filePath);
    if (!f.open(QIODevice::ReadOnly)) {
        qDebug() << "Cannot open file:" << filePath;
        return;
    }
    QString message = "文件解析开始:" + filePath;
    qDebug() << message;
    emit sendMessage(message);
    
    QTextStream ts(&f);
    while (!ts.atEnd()) {
        QString line = ts.readLine();
        if (line.isEmpty()) {
            continue;
        }
        if (line.indexOf("alarm") == 0) {
            continue;
        }
        if (line.size() < 92 || line.size() > 105) {
            continue;
        }

        QStringList parts = line.split(" ");
        if (parts.size() != 4) {
            continue;
        }

        VideoInfo info;
        info.videoPath = parts[0];
        info.videoSize = parts[1].toInt();
        info.timeDiff = parts[3].toInt() - parts[2].toInt();
        info.channel = info.videoPath.section("-", 2, 2).toInt()-1;
        info.date = info.videoPath.section("-", 3, 3);
        int year = info.date.mid(0, 4).toInt();
        int month = info.date.mid(4, 2).toInt();
        int day = info.date.mid(6, 2).toInt();
        vector_video_file_list.push_back(info);

        size[info.channel] += info.videoSize;
        seconds[info.channel] += info.timeDiff;
        day_count[info.channel]++;

        int year_index = year_now-year;

        if(info.channel < 0 || info.channel >= MAX_CHANNEL) {
            qDebug() << "channel:" << info.channel << " is out of range";
            continue;
        }
        if(year_index < 0 || year_index >= MAX_YEAR) {
            qDebug() << "year_index:" << year_index << " is out of range";
            continue;
        }
        if(month < 0 || month > MAX_MONTH) {
            qDebug() << "month:" << month << " is out of range";
            continue;
        }
        if(day < 0 || day > MAX_DAY) {
            qDebug() << "day:" << day << " is out of range";
            continue;
        }

        if(year_index >= 0 )
        {
            video_channel_day_count[info.channel][year_index][month-1][day-1] += info.videoSize;

        }

        if(info.timeDiff > 610) {
            qDebug() << "=== channel:" << info.channel << "timeDiff:" << info.timeDiff << "videoPath:" << info.videoPath;
        }

    }

    for (int i = 0; i < MAX_CHANNEL; i++) {
        bps[i] = (float)size[i] / (float)seconds[i] * 8.0f / 1024.0f / 1024.0f;
        video_channel_size[i] += size[i];
        video_channel_seconds[i] += seconds[i];
        video_channel_bps[i] = bps[i];
        QString message = QString("通道 %1, 波特率 %2 Mbps")
            .arg(i+1)
            .arg((double)bps[i], 0, 'f', 2);
        qDebug() << message;
        emit sendMessage(message);
    }
}

void VideoParser::summarize()
{
    QString message = "汇总完成";
    qDebug() << message;
    emit sendMessage(message);
    
    for (int i = 0; i < MAX_CHANNEL; i++) {
        video_channel_bps[i] = (float)video_channel_size[i] / (float)video_channel_seconds[i] * 8.0f / 1024.0f / 1024.0f;
        
        QString message = QString("通道 %1, 波特率 %2 Mbps")
            .arg(i+1)
            .arg((double)video_channel_bps[i], 0, 'f', 2);
        qDebug() << message;
        emit sendMessage(message);
    }

    dayCount();
    exportExcel();
}

void VideoParser::dayCount()
{
    QString message = "视频天数统计:";
    qDebug() << message;
    emit sendMessage(message);

    for (int i = 0; i < MAX_CHANNEL; i++) {
        for (int j = 0; j < MAX_YEAR; j++) {
            for (int k = 0; k < MAX_MONTH; k++) {
                for (int l = 0; l < MAX_DAY; l++) {
                    if(video_channel_day_count[i][j][k][l] > 100*1024*1024) {
                        day_count[i]++;
                        if(i==22) {
                            qDebug() << "channel:" << i+1 << "year:" << j+year_now << "month:" << k+1 << "day:" << l+1 << "size:" << video_channel_day_count[i][j][k][l];
                        }
                    }
                }
            }
        }
    }
    for (int i = 0; i < MAX_CHANNEL; i++) {
        QString message = QString("通道 %1, 视频天数 %2")
            .arg(i+1)
            .arg(day_count[i]);
        qDebug() << message;
        emit sendMessage(message);
    }
}

void VideoParser::exportExcel()
{
    QString message = "导出Excel文件";
    qDebug() << message;
    emit sendMessage(message);

    QString fileName = QString("%1/%2.csv").arg(m_selectedPath).arg("video_report" );
    QFile file(fileName);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Text)) {
        message = "无法创建文件: " + fileName;
        qDebug() << message;
        emit sendMessage(message);
        return;
    }

    QTextStream out(&file);
    out.setCodec("UTF-8");
//    out << "\xEF\xBB\xBF";

    out << "channel,rate(Mbps),video_count\n";

    for (int i = 1; i < MAX_CHANNEL; i++) {
        out << QString("%1,%2,%3\n")
                   .arg(i)
                   .arg(QString::number(video_channel_bps[i], 'f', 2))
                   .arg(day_count[i]);
    }

    file.close();
    message = "Excel文件导出成功: " + fileName;
    qDebug() << message;
    emit sendMessage(message);
}
