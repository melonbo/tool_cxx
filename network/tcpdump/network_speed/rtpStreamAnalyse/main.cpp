#include <iostream>
#include <fstream>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "pcap/pcap.h"
#include <netinet/ether.h>
#include <netinet/if_ether.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <netinet/udp.h>
#include <netinet/in.h>
//#include <pthread.h>
#include <arpa/inet.h>
#include <pthread.h>
#include <thread>
#include <unistd.h>

using namespace std;
#define MAX_STREAM 10240

#include <map>
#include <list>
std::map<string,int>map_icmp_unreach;
void packetHandler2(unsigned char *user, const struct pcap_pkthdr *pkthdr, unsigned char *packet) {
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
        std::string ip_port = string(ip_to) + ":" + std::to_string(port_to);
        map_icmp_unreach[ip_port] = current;
    }
}

std::map<string,int>map_rtp_stream;
std::string eth_mac;
std::multimap<time_t, int> recv_data;
std::multimap<time_t, int> send_data;

struct st_rtp_header {
    unsigned char v_p_x_cc;
    unsigned char m_pt;
    uint16_t seq_num;
    uint32_t timestamp;
    uint32_t ssrc;
    uint32_t csrc[];
}__attribute__((packed));

struct st_rtp_stream_info{
    uint16_t seq_start;
    uint16_t seq_end;
    uint16_t num;
    uint16_t num_last;
}rtp_stream_info[MAX_STREAM];

void printData(unsigned char* data, int len)
{
    for(int i=0; i<len; i++)
    {
        printf("%02x ", data[i]);
    }
    printf("\n");
}

void clearScreen() {
    // 使用 ANSI 转义码清屏
    std::cout << "\033[2J\033[H";
}

int rtp_stream_num = 0;
void packetHandler(unsigned char *user, const struct pcap_pkthdr *pkthdr, unsigned char *packet) {
    struct ether_header *eth_header = (struct ether_header *)packet;
    char eth_str[100] = {0};
    sprintf(eth_str, "%02x:%02x:%02x:%02x:%02x:%02x",
            eth_header->ether_shost[0], eth_header->ether_shost[1],
             eth_header->ether_shost[2], eth_header->ether_shost[3],
             eth_header->ether_shost[4], eth_header->ether_shost[5]);

    time_t now = time(NULL);
    static time_t last = now;
    if(eth_mac.compare(eth_str)==0){
        for (auto it = send_data.begin(); it != send_data.end();) {
            if (it->first < time(NULL)-5) {
                it = send_data.erase(it);
            } else {
                ++it;
            }
        }
        send_data.insert({now, pkthdr->len});
    }else{
        for (auto it = recv_data.begin(); it != recv_data.end();) {
            if (it->first < time(NULL)-5) {
                it = recv_data.erase(it);
            } else {
                ++it;
            }
        }
        recv_data.insert({now, pkthdr->len});
    }

    uint32_t recv_size = 0;
    uint32_t send_size = 0;
    uint32_t recv_speed = 0;
    uint32_t send_speed = 0;
    if(last != now){
        last = now;
        for (auto it = recv_data.begin(); it != recv_data.end(); ++it) {
            if (it->first != now) {
                recv_size += it->second;
            }
        }
        recv_speed = recv_size/5;

        for (auto it = send_data.begin(); it != send_data.end(); ++it) {
            if (it->first != now) {
                send_size += it->second;
            }
        }
        send_speed = send_size/5;
        printf("speed recv: %d, speed send: %d\n", recv_speed, send_speed);
    }
}

std::string getMACAddress(const std::string& interface) {
    std::string macAddress;
    std::string filePath = "/sys/class/net/" + interface + "/address";
    std::ifstream file(filePath);
    if (file.is_open()) {
        getline(file, macAddress);
        file.close();
    }
    return macAddress;
}

void capRtpPacket()
{
    char errbuf[PCAP_ERRBUF_SIZE];
      pcap_t *handle;

#ifdef ARCH_ARM
      char eth_name[] = "eth0";
#else
      char eth_name[] = "ens33";
#endif
      eth_mac = getMACAddress(eth_name);
      printf("%s mac: %s\n", eth_name, eth_mac.c_str());
      // 打开网卡 eth0
      handle = pcap_open_live(eth_name, BUFSIZ, 1, 1000, errbuf);
      if (handle == nullptr) {
          std::cerr << "Error opening eth: " << errbuf << std::endl;
          return;
      }

      // 设置过滤规则，仅捕获 udp 数据包
      struct bpf_program fp;
      std::string filter = "";
      if (pcap_compile(handle, &fp, filter.c_str(), 0, PCAP_NETMASK_UNKNOWN) == -1) {
          std::cerr << "Error compiling filter: " << pcap_geterr(handle) << std::endl;
          return;
      }
      if (pcap_setfilter(handle, &fp) == -1) {
          std::cerr << "Error setting filter: " << pcap_geterr(handle) << std::endl;
          return;
      }

      if (pcap_set_promisc(handle, 0) != 0) {
          fprintf(stderr, "Couldn't set promiscuous mode: %s\n", pcap_geterr(handle));
          pcap_close(handle);
          return;
      }

        printf("start receive ...\n");
      // 开始捕获数据包，使用 packetHandler 函数处理每个数据包
      pcap_loop(handle, 0, packetHandler, nullptr);

      // 关闭捕获会话
      pcap_close(handle);
}

int main()
{
//    std::thread([]{capRtpPacket();}).detach();
    capRtpPacket();
    while(1) sleep(1);
    return 0;
}
