#include <iostream>
#include <cstring>
#include <cstdlib>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <chrono>
#include <thread>
using namespace std;

#define BYTE_SIZE_RECV 1024
std::string ipaddr_recv = "172.16.8.1";
//std::string ipaddr_recv = "239.192.0.11";
int port_recv = 8888;

double estimate_pi(int num_points) {
    int num_points_in_circle = 0;
    for (int i = 0; i < num_points; ++i) {
        double x = (double)rand() / RAND_MAX;
        double y = (double)rand() / RAND_MAX;
        if (x * x + y * y <= 1) {
            num_points_in_circle++;
        }
    }
    return 4.0 * num_points_in_circle / num_points;
}

int udp_recv()
{
    printf("udp recv\n");
    char recvBuffer[BYTE_SIZE_RECV];
    int sockfd = socket(AF_INET, SOCK_DGRAM, 0);
    if (sockfd < 0) {
        std::cerr << "Error creating socket" << std::endl;
        return 1;
    }

    int buflen = 65535;
    setsockopt(sockfd, SOL_SOCKET, SO_RCVBUF, &buflen, sizeof(buflen));

    struct sockaddr_in srcAddr;
    memset(&srcAddr, 0, sizeof(srcAddr));
    srcAddr.sin_family = AF_INET;
    //inet_pton(AF_INET, localIP.c_str(), &(srcAddr.sin_addr));
    srcAddr.sin_addr.s_addr= htonl(INADDR_ANY);
    srcAddr.sin_port = htons(port_recv);

    int ret = bind(sockfd,(struct sockaddr*)&srcAddr,sizeof(srcAddr));
    if(ret < 0){
        std::cerr << "Error bind socket, errno " << errno << std::endl;
        return 1;
    }

    struct sockaddr_in clientAddr;
    socklen_t addr_len;
    time_t now;
    int number_last = 0;
    while(true){
        time(&now);
        int recvCnt = recvfrom(sockfd, recvBuffer, BYTE_SIZE_RECV, 0,(struct sockaddr*)&clientAddr, &addr_len);
        int* number_now = (int*)(recvBuffer);
        if(*number_now != number_last+1)
            printf("packet lost %d, now %d, last %d\n", (*number_now - number_last), *number_now, number_last);
        number_last = *number_now;
        //printf("time %d: recv %d bytes, %d\n", now, recvCnt, *number_now);
    }
}

int udp_send(int t) {
    printf("udp send\n");
    int sockfd = socket(AF_INET, SOCK_DGRAM, 0);
    if (sockfd < 0) {
        std::cerr << "Error creating socket" << std::endl;
        return 1;
    }

    struct sockaddr_in destAddr;
    memset(&destAddr, 0, sizeof(destAddr));
    destAddr.sin_family = AF_INET;
    destAddr.sin_port = htons(port_recv);
    destAddr.sin_addr.s_addr=inet_addr(ipaddr_recv.c_str());
    //inet_pton(AF_INET, ipaddr_recv.c_str(), &(destAddr.sin_addr));

    unsigned char data[BYTE_SIZE_RECV] = {0};
    time_t time_now;
    time_t time_last;
    int num_now = 0;
    int num_last = 0;
    int speed = 0;
    while(true){
        time(&time_now);
        int* number = (int*)(data);
        *number = *number + 1;

        int bytesSent = sendto(sockfd, data, BYTE_SIZE_RECV, 0, (struct sockaddr*)&destAddr, sizeof(destAddr));
        if (bytesSent < 0) {
            std::cerr << "Error sending data " << errno << std::endl;
            close(sockfd);
            return 1;
        }

        num_now = *number;
        if(abs(time_now-time_last)>=1){
            time_last = time_now;
            speed = (num_now-num_last)*BYTE_SIZE_RECV*8/1024/1024;
            num_last = num_now;
            printf("time %d: send %d bytes, num %d, speed %d Mbps\n", time_now, bytesSent, *number, speed);
        }

        estimate_pi(t);
    }

    close(sockfd);

    return 0;
}

int main(int argc, char* argv[])
{
    bool flag_send = false;
    bool flag_recv = false;
    int flag_time = 0;
    int c;
    while ((c = getopt(argc, argv, "rst:")) != -1)
    {
        switch (c)
        {
            case 'r':
                flag_recv = true;
                break;
            case 's':
                flag_send = true;
                break;
            case 't':
                flag_time = atoi(optarg);
            default:
                break;
        }
    }

    char str[128];
//    sprintf(str, "route add -net %s netmask %s ens33", ipaddr_recv, "255.255.255.255");
//    system(str);

    if(flag_send) udp_send(flag_time);
    if(flag_recv) udp_recv();

    return 0;
}
