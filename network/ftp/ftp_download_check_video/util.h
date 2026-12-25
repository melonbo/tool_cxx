#ifndef UTIL_H
#define UTIL_H
#include <QString>
#include <QDateTime>
#include <QDebug>
#include <vector>

#define YEAR_START  1970
#define YEAR_STOP   2038

typedef struct{
    int size;
    time_t start;
    time_t stop;
    std::string name;
}FILE_PROPERTY;

extern std::vector <FILE_PROPERTY> recordFiles_zhu[40];
extern std::vector <FILE_PROPERTY> recordFiles_bei[40];

int get_timestamp(QString str);
const char* formatTimestamp(time_t timestamp);
time_t getPreviousDayTimestamp(time_t timestamp);
time_t getNextDayTimestamp(time_t timestamp);
time_t getPreviousMonthTimestamp(time_t timestamp);
time_t getNextMonthTimestamp(time_t timestamp);
time_t getCurrentMonthTimestampStart();
time_t getDayTimestampStart(QDateTime datetime);
time_t getMonthTimestampFormDay(time_t timestamp);
time_t getDayTimestampFormMonth(time_t timestamp);
void build_timestamp_table(int start_year, int end_year);

#endif // UTIL_H
