//#include <QCoreApplication>
#include "onvif/CameraConfig.h"
#include <getopt.h>
#include <sstream>
#include <ctime>

#define MAX_IPC 100
char username[] = "admin";
char password[] = "waycom12345";

bool flag_probe_all = false;
bool flag_set_time = false;
bool flag_set_all = false;
bool flag_set_osd = false;
bool flag_set_addr = false;
bool flag_resolution = false;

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
    int ret = 0;
    int loop_time = 1;
    std::string ipaddr;
    std::string osd;
    std::string time_string;
    IP *ip_array;
    int num = MAX_IPC;
    CameraConfig *configCamera = new CameraConfig();

    if(argc<2) {
        printf("nead params ...\n");
        return -1;
    }

    int option = 0;
    const char* short_options = "ahpi:o:t:l:r";
    const struct option long_options[] = {
        {"probe", no_argument, nullptr, 'p'},
        {"ipaddr", required_argument, nullptr, 'i'},
        {"osd", required_argument, nullptr, 'o'},
        {"time", required_argument, nullptr, 't'},
        {"loop", required_argument, nullptr, 'l'},
        {"resolution", required_argument, nullptr, 'r'},
        {nullptr, 0, nullptr, 0}  // 结束标记
    };

    while ((option = getopt_long(argc, argv, short_options, long_options, nullptr)) != -1) {
        switch (option) {
            case 'i':
                // 通过 optarg 获取参数值
                flag_set_addr = true;
                ipaddr = optarg;
                break;
            case 'o':
                osd = optarg;
                flag_set_osd = true;
                break;
            case 'a':
                flag_set_all = true;
                flag_probe_all = true;
                flag_set_time = true;
                break;
            case 't':
                time_string = optarg;
                flag_set_time = true;
                break;
            case 'p':
                flag_probe_all = true;
                break;
            case 'l':
                loop_time = std::stoi(optarg);
                break;
            case 'h':
                std::cout << "Usage: " << argv[0] << " [--ipaddr <ip>] [--probe] [--osd <text>] [--time <2000-00-00T00:00:00>]" << std::endl;
                return 0;
            case '?':
                // 无法识别的选项或缺少参数时，会返回 '?'，可以根据需要进行处理
                std::cout << "Unknown option or missing argument: " << static_cast<char>(optopt) << std::endl;
                return 1;
        }
    }


    if(flag_set_addr){
        configCamera->init(ipaddr.data(), username, password);
    }

    if(flag_probe_all){
        ret = camera_findAll(&ip_array, &num);
        printf("find %d camera\n", ret);
    }


    if(flag_set_time){
        if(flag_set_all){
            for(int i=0; i<num; i++){
                configCamera->init(ip_array[i].ip, username, password);

                configCamera->getCameraInfo();
                std::tm timeStruct = getDatetime(time_string);
                configCamera->setSystemDateAndTime(timeStruct.tm_year, timeStruct.tm_mon, timeStruct.tm_mday, timeStruct.tm_hour, timeStruct.tm_min, timeStruct.tm_sec);
            }
        }else{
            configCamera->getCameraInfo();
            std::tm timeStruct = getDatetime(time_string);
            configCamera->setSystemDateAndTime(timeStruct.tm_year, timeStruct.tm_mon, timeStruct.tm_mday, timeStruct.tm_hour, timeStruct.tm_min, timeStruct.tm_sec);
        }
    }

    if(flag_set_osd){
        if(flag_set_all){
            for(int i=0; i<num; i++)
            {
                configCamera->init(ip_array[i].ip, username, password);
                configCamera->setCameraAlarmOsd(osd);
            }
        }else{
            configCamera->setCameraAlarmOsd(osd);
        }
    }

    if(flag_resolution){
        configCamera->setMainReslution(1280, 720);
        configCamera->setSubReslution(640, 480);
    }
}


//    Camera myCamera;
//    myCamera.init("172.16.41.1", "admin", "waycom12345");
//    myCamera.init("172.16.41.250", "admin", "admin123");

//    int ret = myCamera.getCameraInfo();

//    myCamera.setMainReslution(1280, 720);
//    myCamera.setSubReslution(640, 480);

//    myCamera.setMainFrameRateLimit(15);
//    myCamera.setSubFrameRateLimit(15);

//    myCamera.setMainBitrateLimit(1024);
//    myCamera.setSubBitrateLimit(1024);

//    myCamera.setMainFrameGovLength(15);
//    myCamera.setSubFrameGovLength(15);

//    myCamera.setVideoConfig(MAINSTREAM);
//    myCamera.setVideoConfig(SUBSTREAM);

/****************find all camera***************/
//    IP *ip_array;
//    int num = 30;
//    camera_findAll(&ip_array, &num);
/**********************************************/

//    myCamera.setSystemDateAndTime(2019, 06, 6, 00, 00, 00);


//    ret = myCamera.getOSDOption();
//    ret = myCamera.getOSDs();
//    myCamera.deleteOSD();
//    myCamera.createOSD();

//    myCamera.getSnapshot();

