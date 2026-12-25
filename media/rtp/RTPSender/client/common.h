#ifndef __COMMON_H__
#define __COMMON_H__
#include <iostream>
#include <eXosip2/eXosip.h>
#include <netinet/in.h>
#include <pthread.h>
#include <unistd.h>
#include <vector>
#include <sstream>

#define IPC_MAX 40
#define SIP_ID_LEN 20


struct config
{
    int server_port;
    int local_port;
    int camera_count;
    int register_protcal;

    std::string server_sip_01;
    std::string server_ip_01;

    std::string server_sip_02;
    std::string server_ip_02;

    std::string server_sip_03;
    std::string server_ip_03;

    std::string password;
    std::string sip_realm;

    std::string local_sip;
    std::string local_ip_in;
    std::string local_ip_out;

    std::string camera_ip[IPC_MAX];
    std::string camera_sip[IPC_MAX];
};


typedef config Config;

extern Config conf;

#endif
