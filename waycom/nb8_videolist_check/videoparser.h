#ifndef VIDEOPARSER_H
#define VIDEOPARSER_H

#include <QObject>
#include <QString>
#include <QStringList>
#include <QVector>

struct VideoInfo {
    QString videoPath;
    QString date;
    int videoSize;
    int timeDiff;
    int channel;
};
Q_DECLARE_METATYPE(VideoInfo)

#define MAX_CHANNEL 38
#define MAX_DAY 31
#define MAX_MONTH 12
#define MAX_YEAR 2

class VideoParser : public QObject
{
    Q_OBJECT

public:
    explicit VideoParser(QObject *parent = nullptr);
    void setSelectedPath(const QString &selectedPath){m_selectedPath = selectedPath;}
    Q_INVOKABLE void parseFile(const QString &filePath);
    //汇总所有文件的视频信息        
    Q_INVOKABLE void summarize();
    void dayCount();
    void exportExcel();

public:
    QVector <VideoInfo> vector_video_file_list;
    uint64_t video_channel_size[MAX_CHANNEL] = {0};
    int video_channel_seconds[MAX_CHANNEL] = {0};
    float video_channel_bps[MAX_CHANNEL] = {0.0f};  
    int64_t video_channel_day_count[MAX_CHANNEL][MAX_YEAR][MAX_MONTH][MAX_DAY] = {0};
    int day_count[MAX_CHANNEL] = {0};
    int year_now = 0;

signals:
    void videoFound(const VideoInfo &info);
    void parsingStarted(const QString &filePath);
    void parsingFinished(const QString &filePath, float *bps);
    void summarizeFinished(float *bps);
    void sendMessage(const QString &message);

private:
    QStringList m_videolistFiles;
    QString m_selectedPath;
};

#endif
