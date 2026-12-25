#ifndef UTIL_H
#define UTIL_H
#include "common.h"
#include <stdlib.h>
#include <stdio.h>
#include <unistd.h>
#include <vector>
#include <iostream>
#include <fstream>
#include <string>
#include <sstream>
#include "pcap/pcap.h"
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <netinet/udp.h>

typedef struct{
    char file_name[100];
    int start_time;
    int stop_time;
    int file_size;
    int channel;
    int64_t duration;
    int64_t offset;
}t_record_info;

typedef struct{
    char ItemName[100];
    char DeviceID[100];
    char Name[100];
    char Manufacturer[100];
    char Model[100];
    char Owner[100];
    char CivilCode[100];
    char Address[100];
    char Parental[100];
    char ParentID[100];
    char RegisterWay[100];
    char Secrecy[100];
    char SafetyWay[100];
    char IPAddress[100];
    int Port;
}t_ipc_info;

typedef struct{
    std::string project_name;
    int train_num;
    int room_num;
    int room_sum;
    int ipc_num;
    int key_a;
}t_host_device_info;

typedef enum{
    STREAM_TYPE_PS = 1,
    STREAM_TYPE_TS = 2
}STREAM_TYPE;

typedef enum{
    INVITE_TYPE_INVALID_STREAM = 0,
    INVITE_TYPE_REALTIME_STREAM = 1,
    INVITE_TYPE_PLAYBACK_STREAM = 2,
    INVITE_TYPE_DOWNLOAD_STREAM = 3
}INVITE_TYPE;

extern t_host_device_info host_device;
extern t_ipc_info ipc_list[IPC_MAX];
int get_local_ip(const char *eth_inf, char *ip);
void to_utc(int seconds);
int get_ipc_index(const char* DeviceID);
bool copyFile(const std::string& file_src, const std::string& file_dst);//复制文件
std::vector<std::string> split(const std::string& str, char delimiter);//将给定的字符串按照指定的分隔符进行分割
void capICMP();
#endif // UTIL_H
