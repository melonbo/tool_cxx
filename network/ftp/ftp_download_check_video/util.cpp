#include "util.h"

std::vector <FILE_PROPERTY> recordFiles_zhu[40];
std::vector <FILE_PROPERTY> recordFiles_bei[40];

int get_timestamp(QString str)
{
    QString format = "yyyyMMdd-HHmmss";  // 时间格式

    // 解析时间字符串
    QDateTime dateTime = QDateTime::fromString(str, format);

    // 设置为 UTC 或本地时间
    dateTime.setTimeSpec(Qt::UTC);  // 可改为 Qt::LocalTime 解析本地时间

    // 获取 Unix 时间戳（秒）
    int timestamp = dateTime.toSecsSinceEpoch();

    return timestamp;
}

const char* formatTimestamp(time_t timestamp) {
    struct tm* timeStruct = gmtime(&timestamp);
    static char buffer[256];
    strftime(buffer, sizeof(buffer), "%Y-%m-%d %H:%M:%S", timeStruct);
    printf("%s %lld\n", buffer, timestamp);
    return buffer;
}

time_t getPreviousDayTimestamp(time_t timestamp) {
    struct tm* timeStruct = localtime(&timestamp);
    timeStruct->tm_mday -= 1;
    return mktime(timeStruct);
}

time_t getNextDayTimestamp(time_t timestamp) {
    struct tm* timeStruct = localtime(&timestamp);
    timeStruct->tm_mday += 1;
    return mktime(timeStruct);
}

time_t getPreviousMonthTimestamp(time_t timestamp) {
    struct tm* timeStruct = localtime(&timestamp);
    if (timeStruct->tm_mon > 0) {
        timeStruct->tm_mon -= 1;
    } else {
        timeStruct->tm_mon = 11;
        timeStruct->tm_year -= 1;
    }
    return mktime(timeStruct);
}

time_t getNextMonthTimestamp(time_t timestamp) {
    struct tm* timeStruct = localtime(&timestamp);
    if (timeStruct->tm_mon < 11) {
        timeStruct->tm_mon += 1;
    } else {
        timeStruct->tm_mon = 0;
        timeStruct->tm_year += 1;
    }
    return mktime(timeStruct);
}

time_t getMonthTimestampFormDay(time_t timestamp)
{
    QDateTime dateTime = QDateTime::fromSecsSinceEpoch(timestamp);
    // 获取年份和月份
    int year = dateTime.date().year();
    int month = dateTime.date().month();

    // 创建当月第一天的日期
    QDate firstDayOfMonth(year, month, 1);
    qDebug() << "当月第一天:" << firstDayOfMonth;

    // 创建当月第一天0点的DateTime对象，设置时区为UTC
    QDateTime firstDayDateTime(firstDayOfMonth, QTime(0, 0), Qt::UTC);
    qDebug() << "当月第一天0点的DateTime:" << firstDayDateTime;

    qint64 timestamp_out = firstDayDateTime.toSecsSinceEpoch();
    qDebug() << "当月第一天0点的时间戳：" << timestamp_out;

    return timestamp_out;
}

time_t getDayTimestampStart(QDateTime datetime)
{
    // 获取年份和月份
    int year = datetime.date().year();
    int month = datetime.date().month();
    int day = datetime.date().day();

    // 创建当月第一天的日期
    QDate firstDayOfMonth(year, month, day);
    qDebug() << "当天:" << firstDayOfMonth;

    // 创建当月第一天0点的DateTime对象，设置时区为UTC
    QDateTime firstDayDateTime(firstDayOfMonth, QTime(0, 0), Qt::UTC);
    qDebug() << "当天0点的DateTime:" << firstDayDateTime;

    qint64 timestamp_out = firstDayDateTime.toSecsSinceEpoch();
    qDebug() << "当天0点的时间戳：" << timestamp_out;

    return timestamp_out;
}

time_t getCurrentMonthTimestampStart(){
    // 获取当前日期
    QDate currentDate = QDate::currentDate();
    qDebug() << "当前日期:" << currentDate;

    // 获取年份和月份
    int year = currentDate.year();
    int month = currentDate.month();

    // 创建当月第一天的日期
    QDate firstDayOfMonth(year, month, 1);
    qDebug() << "当月第一天:" << firstDayOfMonth;

    // 创建当月第一天0点的DateTime对象，设置时区为UTC
    QDateTime firstDayDateTime(firstDayOfMonth, QTime(0, 0), Qt::UTC);
    qDebug() << "当月第一天0点的DateTime:" << firstDayDateTime;

    qint64 timestamp = firstDayDateTime.toSecsSinceEpoch();
    qDebug() << "当月第一天0点的时间戳：" << timestamp;

    return timestamp;
}

int timestamp_table[YEAR_STOP-YEAR_START+1][12][31] = {0};
void build_timestamp_table(int start_year, int end_year) {
    struct tm time_info = {};

    for (int year = start_year; year <= end_year; ++year) {
        for (int month = 1; month <= 12; ++month) {
            for (int day = 1; day <= 31; ++day) {
                // 初始化 tm 结构
                time_info.tm_year = year - 1900;  // 年份从 1900 开始
                time_info.tm_mon = month - 1;     // 月份从 0 开始
                time_info.tm_mday = day;
                time_info.tm_hour = 0;            // 00:00
                time_info.tm_min = 0;
                time_info.tm_sec = 0;
                time_info.tm_isdst = -1;          // 自动计算夏令时

                // 使用 mktime 获取时间戳
                time_t timestamp = mktime(&time_info);
                if (timestamp != -1) {
                    timestamp_table[end_year-start_year][month-1][day-1] = timestamp;
                }
                //printf("%04d-%02d-%02d %02d:%02d:%02d    %d\n", year, month, day, 0, 0, 0, timestamp);
            }
        }
    }
}
