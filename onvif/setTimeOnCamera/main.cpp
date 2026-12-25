//#include <QCoreApplication>
#include "onvif/CameraConfig.h"
#include <getopt.h>
#include <sstream>
#include <ctime>

char username[] = "admin";
char password[] = "waycom12345";

tm getDatetime(std::string time_string)
{
    std::tm timeStruct = {};

    if(time_string.empty()){
        time_t time_t_now;
        struct tm* tm_now;
        time(&time_t_now);
        time_t_now -= 8*60*60;
        tm_now = localtime(&time_t_now);

        timeStruct.tm_year = tm_now->tm_year + 1900;
        timeStruct.tm_mon = tm_now->tm_mon + 1;
        timeStruct.tm_mday = tm_now->tm_mday;
        timeStruct.tm_hour = tm_now->tm_hour;
        timeStruct.tm_min = tm_now->tm_min;
        timeStruct.tm_sec = tm_now->tm_sec;
    }
    else{
        std::istringstream iss(time_string);
        char delimiter;
        // 解析年份、月份、日期、小时、分钟和秒钟
        iss >> timeStruct.tm_year >> delimiter
            >> timeStruct.tm_mon  >> delimiter
            >> timeStruct.tm_mday >> delimiter
            >> timeStruct.tm_hour >> delimiter
            >> timeStruct.tm_min  >> delimiter
            >> timeStruct.tm_sec;

        timeStruct.tm_year -= 1900;
        timeStruct.tm_mon -= 1;

        time_t timeValue = std::mktime(&timeStruct);
        timeValue -= 8*60*60;
        struct tm* tm_now;
        tm_now = localtime(&timeValue);
        timeStruct.tm_year = tm_now->tm_year + 1900;
        timeStruct.tm_mon = tm_now->tm_mon + 1;
        timeStruct.tm_mday = tm_now->tm_mday;
        timeStruct.tm_hour = tm_now->tm_hour;
        timeStruct.tm_min = tm_now->tm_min;
        timeStruct.tm_sec = tm_now->tm_sec;
    }

    printf("set time: %04d-%02d-%02d %02d:%02d:%02d\n", timeStruct.tm_year, timeStruct.tm_mon, timeStruct.tm_mday, timeStruct.tm_hour, timeStruct.tm_min, timeStruct.tm_sec);
    return timeStruct;
}

int main(int argc, char*argv[])
{
    std::string time_string;
    CameraConfig *configCamera = new CameraConfig();
    configCamera->init(argv[1], username, password);
    configCamera->getCameraInfo();
    std::tm timeStruct = getDatetime(time_string);
    configCamera->setSystemDateAndTime(timeStruct.tm_year, timeStruct.tm_mon, timeStruct.tm_mday, timeStruct.tm_hour, timeStruct.tm_min, timeStruct.tm_sec);
}


