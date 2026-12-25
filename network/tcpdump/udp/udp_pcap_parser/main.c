#include <string.h>
#include <stdio.h>
#include <string.h>
#include "pcap/pcap.h"
#include <errno.h>

char filename[128];
char ipaddr[20];
uint port;
char outputfile[128] = {0};
char codec_format[128] = {0};
char filter_exp[128] = {0};

int offset = 14+20+8;
int lenth = 0;
int is_tcp = 0;

void printBuff(u_char* data, int len)
{
    for(int i=0; i<len; i++){
        printf("%02x ", data[i]);
    }
    printf("\n");
}

int is_rtp(const struct pcap_pkthdr *pkthdr, const u_char *packet)
{
    printBuff(packet, 44);
    for(int i=42; i<50; i++)
    {
        if(packet[i]==0x80 && packet[i+1]==0x60)
        {
            return i;
        }
    }
    return 0;
}

//frame 14, IP 20, udp 8
//frame 14, IP 20, tcp 32
u_int16_t packet_head = 14+20+8;
void packet_handler(u_char *user, const struct pcap_pkthdr *pkthdr, const u_char *packet) {
    printBuff(packet+packet_head+offset, lenth);
}

int main(int argc, char* argv[])
{
    if(argc < 4) {
        printf("./run file ip port offset lenth udp/tcp\n");
        return 0;
    }else{
//        for(int i=0; i<argc; i++)
//            printf("%s\n", argv[i]);
        sprintf(filename, argv[1]);
        sprintf(ipaddr, argv[2]);
        port  = atoi(argv[3]);
        //printf("input file is %s, ipaddr %s, port %d\n", filename, ipaddr, port);
        if(argc>4) offset = atoi(argv[4]);
        if(argc>5) lenth = atoi(argv[5]);
    }


    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *handle;
    const u_char *packet;
    struct pcap_pkthdr hdr;

    // 打开文件
    handle = pcap_open_offline(filename, errbuf);
    if (handle == NULL) {
        fprintf(stderr, "Error opening file: %s\n", errbuf);
        return 1;
    }

    // 设置过滤器
    sprintf(filter_exp, "udp and host %s and port %d", ipaddr, port);
    struct bpf_program fp;
    if (pcap_compile(handle, &fp, filter_exp, 0, PCAP_NETMASK_UNKNOWN) == -1) {
        fprintf(stderr, "Error compiling filter: %s\n", pcap_geterr(handle));
        return 1;
    }
    if (pcap_setfilter(handle, &fp) == -1) {
        fprintf(stderr, "Error setting filter: %s\n", pcap_geterr(handle));
        return 1;
    }

    // 循环处理数据包
    pcap_loop(handle, 0, packet_handler, NULL);

    // 关闭文件
    pcap_close(handle);
//    printf("deal data finished\n");
    return 0;
}


/*
#include <pcap/pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#define RTP_HEADER_SIZE 12
#define IP_HEADER_SIZE 20
#define UDP_HEADER_SIZE 8

void process_packet(const u_char *packet, bpf_u_int32 caplen, FILE *output_file, uint16_t rtp_port) {
    // 跳过以太网头部，假设以太网头部长度为14字节
    const u_char *ip_header = packet + 14;
    const u_char *udp_header = ip_header + IP_HEADER_SIZE;
    const u_char *rtp_header = udp_header + UDP_HEADER_SIZE;
    const u_char *payload = rtp_header + RTP_HEADER_SIZE;

    // 提取UDP头部信息
    uint16_t src_port = ntohs(*(uint16_t *)(udp_header));
    uint16_t dst_port = ntohs(*(uint16_t *)(udp_header + 2));

    printf(" ===== %d %d, %d %d\n", src_port, dst_port, src_port == rtp_port, dst_port == rtp_port);

    // 检查是否为目标RTP端口
    if (src_port == rtp_port || dst_port == rtp_port) {
        // 计算RTP负载长度
        printf("0000000000  %d %d\n", src_port, rtp_port);
        int rtp_payload_length = caplen - (14 + IP_HEADER_SIZE + UDP_HEADER_SIZE + RTP_HEADER_SIZE);
        if (rtp_payload_length > 0) {
            fwrite(payload, 1, rtp_payload_length, output_file);
        }
    }
}

int main(int argc, char *argv[]) {
    if (argc != 4) {
        fprintf(stderr, "Usage: %s <input_pcap_file> <output_file> <rtp_port>\n", argv[0]);
        return 1;
    }

    char *input_pcap_file = argv[1];
    char *output_file_name = argv[2];
    uint16_t rtp_port = atoi(argv[3]);

    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *handle = pcap_open_offline(input_pcap_file, errbuf);
    if (handle == NULL) {
        fprintf(stderr, "Could not open pcap file: %s\n", errbuf);
        return 1;
    }

    FILE *output_file = fopen(output_file_name, "wb");
    if (output_file == NULL) {
        perror("Could not open output file");
        pcap_close(handle);
        return 1;
    }

    struct pcap_pkthdr *header;
    const u_char *packet;
    int result;

    while ((result = pcap_next_ex(handle, &header, &packet)) >= 0) {
        if (result == 0) {
            // 超时，没有读取到包，继续读取下一个包
            continue;
        }
        process_packet(packet, header->caplen, output_file, rtp_port);
    }

    if (result == -1) {
        fprintf(stderr, "Error reading pcap file: %s\n", pcap_geterr(handle));
    }

    fclose(output_file);
    pcap_close(handle);

    return 0;
}
*/

