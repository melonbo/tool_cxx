#include "util.h"
#include <fcntl.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <arpa/inet.h>
#include <stdio.h>
#include <unistd.h>
#include <stdlib.h>
#include <netinet/in.h>
#include <pthread.h>
#include <string.h>
#include <errno.h>
#include <QDateTime>
#include <QDebug>

extern t_ipc_info ipc_list[IPC_MAX];
t_host_device_info host_device;

int get_local_ip(const char *eth_inf, char *ip)
{
    int sd;
    struct sockaddr_in sin;
    struct ifreq ifr;
#define IP_SIZE 	16

    printf("get ip of %s\n", eth_inf);
    sd = socket(AF_INET, SOCK_DGRAM, 0);
    if (-1 == sd)
    {
        printf("socket error: %s\n", strerror(errno));
        return -1;
    }

    strncpy(ifr.ifr_name, eth_inf, IFNAMSIZ);
    ifr.ifr_name[IFNAMSIZ - 1] = 0;

    // if error: No such device
    if (ioctl(sd, SIOCGIFADDR, &ifr) < 0)
    {
        printf("get_local_ip, ioctl error: %s\n", strerror(errno));
        close(sd);
        return -1;
    }

    memcpy(&sin, &ifr.ifr_addr, sizeof(sin));
    snprintf(ip, IP_SIZE, "%s", inet_ntoa(sin.sin_addr));
    printf("get local ip %s %s\n", eth_inf, ip);

    close(sd);
    return 0;
}

void to_utc(int seconds)
{
    QDateTime dateTime;
    qDebug() << dateTime.fromTime_t(seconds).toString("yyyy-MM-dd hh:mm:ss[:zzz]");
}

int get_ipc_index(const char* DeviceID)
{
    printf("get ipc index of %s\n", DeviceID);
    for(int i=0; i<conf.camera_count; i++)
    {
        if(strcmp(ipc_list[i].DeviceID, DeviceID) == 0)
            return i;
    }
    return -1;
}

bool copyFile(const std::string& file_src, const std::string& file_dst) {
    std::ifstream src(file_src, std::ios::binary);
    std::ofstream dst(file_dst, std::ios::binary);

    if (!src || !dst) {
        return false;
    }

    dst << src.rdbuf();

    return true;
}

std::vector<std::string> split(const std::string& str, char delimiter) {
    std::vector<std::string> tokens;
    std::stringstream ss(str);
    std::string token;

    while (std::getline(ss, token, delimiter)) {
        tokens.push_back(token);
        //std::cout << token << std::endl;
    }

    return tokens;
}

#include <QMap>
QMap<QString,int>map_icmp_unreach;

void show_map_icmp_unreach()
{
    for(QMap<QString,int>::iterator it=map_icmp_unreach.begin(); it!=map_icmp_unreach.end(); ++it)
    {
        qDebug() << "=========" << it.key() << it.value();
    }
}

bool is_icmp_unreach(const char* ip_port)
{
    time_t current;
    time(&current);

    if(map_icmp_unreach.contains(ip_port))
    {
        int key = map_icmp_unreach[ip_port];
        if(abs(current-key) > 5)
        {
            map_icmp_unreach.remove(ip_port);
            return false;
        }
        else
        {
            return true;
        }
    }
    else
    {
        return false;
    }
}

void remove_icmp_unreach_outtime()
{
    time_t current;
    time(&current);

    for(QMap<QString,int>::iterator it=map_icmp_unreach.begin(); it!=map_icmp_unreach.end(); ++it)
    {
        qDebug() << "=========" << it.key() << it.value();
    }
}

void packetHandler(unsigned char *user, const struct pcap_pkthdr *pkthdr, unsigned char *packet) {
    // 解析数据包，获取ICMP头
    const struct iphdr *ipHeader = reinterpret_cast<const struct iphdr*>(packet + 14);  // 14是以太网帧头的长度
    const struct icmphdr *icmpHeader = reinterpret_cast<const struct icmphdr*>(packet + 14 + ipHeader->ihl * 4);  // 偏移到ICMP头
    const struct iphdr *ipHeader_data = reinterpret_cast<const struct iphdr*>(packet + 14 + ipHeader->ihl * 4 + sizeof(struct icmphdr));
    const struct udphdr *udpHeader_data = reinterpret_cast<const struct udphdr*>(packet + 14 + ipHeader->ihl * 4 + sizeof(struct icmphdr) + 20);

    const char ip_from[20];
    const char ip_to[20];
    strcpy(ip_from, inet_ntoa(*(in_addr*)&ipHeader_data->saddr));
    strcpy(ip_to, inet_ntoa(*(in_addr*)&ipHeader_data->daddr));
    u_int16_t  port_from = ntohs(udpHeader_data->source);
    u_int16_t  port_to   = ntohs(udpHeader_data->dest);

    // 检查是否是ICMP回显请求（ping）数据包
    if (icmpHeader->type == ICMP_DEST_UNREACH) {
        printf("receive icmp dest unreach, from %s:%d to %s:%d\n", ip_from, port_from, ip_to, port_to);
        time_t current;
        time(&current);
        QString ip_port = QString(ip_to) + ":" + QString::number(port_to);
        map_icmp_unreach[ip_port] = current;
    }
}

void capICMP()
{
    char errbuf[PCAP_ERRBUF_SIZE];
      pcap_t *handle;

#ifdef ARCH_ARM
      char eth_name[] = "eth0";
#else
      char eth_name[] = "ens33";
#endif
      // 打开网卡 eth0
      handle = pcap_open_live(eth_name, BUFSIZ, 1, 1000, errbuf);
      if (handle == nullptr) {
          std::cerr << "Error opening eth: " << errbuf << std::endl;
          return 1;
      }

      // 设置过滤规则，仅捕获 ICMP 数据包
      struct bpf_program fp;
      std::string filter = "icmp";
      if (pcap_compile(handle, &fp, filter.c_str(), 0, PCAP_NETMASK_UNKNOWN) == -1) {
          std::cerr << "Error compiling filter: " << pcap_geterr(handle) << std::endl;
          return 1;
      }
      if (pcap_setfilter(handle, &fp) == -1) {
          std::cerr << "Error setting filter: " << pcap_geterr(handle) << std::endl;
          return 1;
      }

      // 开始捕获数据包，使用 packetHandler 函数处理每个数据包
      pcap_loop(handle, 0, packetHandler, nullptr);

      // 关闭捕获会话
      pcap_close(handle);
}
