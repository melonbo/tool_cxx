#include <getopt.h>
#include <sstream>
#include <ctime>
#include <vector>
#include <set>
#include <string>
#include "onvif/CameraConfig.h"

char username[] = "admin";
char password[] = "waycom12345";
bool flag_set_all = false;
bool flag_probe = false;
bool flag_set_time = false;
bool flag_set_osd = false;
std::string ipaddr;
std::string osd;
std::string osd_01;
std::string osd_02;
std::string time_string;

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

void get_option(int argc, char*argv[])
{
    int c;
    while ((c = getopt(argc, argv, "i:o:s:atp")) != -1)
    {
        switch (c)
        {
            case 'i':
                ipaddr = optarg;
                printf("ip addr is %s\n", ipaddr.c_str());
                break;
            case 't':
                flag_set_time = true;
                break;
            case 'o':
                osd_01 = optarg;
                printf("set osd: %s\n", osd.c_str());
                flag_set_osd = true;
                break;
            case 's':
                osd_02 = optarg;
                printf("set osd: %s\n", osd.c_str());
                flag_set_osd = true;
                break;
            case 'p':
                flag_probe = true;
                break;
            case 'a':
                flag_set_all = true;
                flag_probe = true;
                break;
            default:
                break;
        }
    }
}

int main(int argc, char*argv[])
{
    char ip_list[2048] = {0};
    std::vector<std::string> strArray;
    get_option(argc, argv);

    if(flag_probe)
    {
        int num = 100;
        IP *ip_array;
        int ret = camera_findAll(&ip_array, &num);
        for(int i=0; i<ret; i++)
        {
            strArray.push_back(ip_array[i].ip);
        }
        std::set<std::string> uniqueStrings(strArray.begin(), strArray.end());
        strArray.assign(uniqueStrings.begin(), uniqueStrings.end());
//        printf("find %d camera\n", strArray.size());
        for(auto item : strArray){
            //printf("%s\n", item.c_str());
            if(strlen(ip_list))
                sprintf(&ip_list[strlen(ip_list)], "-");

            sprintf(ip_list+strlen(ip_list), "%s", item.c_str());
        }
        printf("%s\n", ip_list);
    }

    if(flag_set_time)
    {
        if(flag_set_all)
        {
            for(const auto &item : strArray)
            {
                CameraConfig *configCamera = new CameraConfig();
                configCamera->init(item.c_str(), username, password);
                configCamera->getCameraInfo();
                std::tm timeStruct = getDatetime(time_string);
                configCamera->setSystemDateAndTime(timeStruct.tm_year, timeStruct.tm_mon, timeStruct.tm_mday, timeStruct.tm_hour, timeStruct.tm_min, timeStruct.tm_sec);
                delete configCamera;
            }
        }
        else
        {
            CameraConfig *configCamera = new CameraConfig();
            configCamera->init(ipaddr.c_str(), username, password);
            configCamera->getCameraInfo();
            std::tm timeStruct = getDatetime(time_string);
            configCamera->setSystemDateAndTime(timeStruct.tm_year, timeStruct.tm_mon, timeStruct.tm_mday, timeStruct.tm_hour, timeStruct.tm_min, timeStruct.tm_sec);
            delete configCamera;
        }
    }

    if(flag_set_osd)
    {
        if(flag_set_all)
        {
            for(const auto &item : strArray)
            {
                CameraConfig *configCamera = new CameraConfig();
                configCamera->init(item.c_str(), username, password);
                configCamera->setCameraAlarmOsd(osd_01.c_str(), osd_02.c_str());
                delete configCamera;
            }
        }
        else
        {
            CameraConfig *configCamera = new CameraConfig();
            configCamera->init(ipaddr.c_str(), username, password);
            configCamera->setCameraAlarmOsd(osd_01.c_str(), osd_02.c_str());
            delete configCamera;
        }
    }

    return 0;
}




