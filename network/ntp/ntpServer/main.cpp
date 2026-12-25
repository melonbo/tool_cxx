#include <iostream>
#include <ctime>
#include <chrono>
#include <cstring>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>

using namespace std;

// NTP时间戳的起始时间，NTP使用1900年作为起始时间
#define NTP_TIMESTAMP_DELTA 2208988800ull

// NTP报文结构
struct ntp_packet {
    uint8_t leap_ver_mode; // Leap Indicator (2 bits) + Version Number (3 bits) + Mode (3 bits)
    uint8_t stratum;
    uint8_t poll;
    uint8_t precision;
    uint32_t root_delay;
    uint32_t root_dispersion;
    uint32_t ref_id;
    uint32_t ref_ts_sec;
    uint32_t ref_ts_frac;
    uint32_t origin_ts_sec;
    uint32_t origin_ts_frac;
    uint32_t recv_ts_sec;
    uint32_t recv_ts_frac;
    uint32_t tx_ts_sec;
    uint32_t tx_ts_frac;
};

// 获取当前时间的NTP时间戳
uint64_t get_ntp_timestamp() {
    auto now = chrono::system_clock::now();
    auto epoch = now.time_since_epoch();
    auto seconds = chrono::duration_cast<chrono::seconds>(epoch);
    auto fraction = chrono::duration_cast<chrono::nanoseconds>(epoch - seconds);

    uint64_t ntp_timestamp = (uint64_t)seconds.count() + NTP_TIMESTAMP_DELTA - 8*60*60;
    ntp_timestamp = (ntp_timestamp << 32) + ((uint32_t)(((double)fraction.count() / (double)chrono::nanoseconds::period::den) * (double)(0xFFFFFFFF)));
    return ntp_timestamp;
}

int main() {
    int sockfd;
    sockaddr_in server_addr, client_addr;
    socklen_t client_len = sizeof(client_addr);
    ntp_packet packet;

    // 创建Socket
    if ((sockfd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)) == -1) {
        cerr << "Error: Unable to create socket." << endl;
        return 1;
    }

    // 设置服务器地址和端口
    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_addr.s_addr = htonl(INADDR_ANY);
    server_addr.sin_port = htons(123); // NTP默认端口号

    // 绑定Socket
    if (bind(sockfd, (sockaddr*)&server_addr, sizeof(server_addr)) == -1) {
        cerr << "Error: Unable to bind socket." << endl;
        close(sockfd);
        return 1;
    }

    cout << "NTP server is running..." << endl;

    while (true) {
        // 接收客户端请求
        if (recvfrom(sockfd, &packet, sizeof(packet), 0, (sockaddr*)&client_addr, &client_len) == -1) {
            cerr << "Error: Unable to receive data." << endl;
            continue;
        }

        // 获取接收时间戳
        uint64_t recv_ts = get_ntp_timestamp();

        // 处理请求
        uint32_t origin_ts_sec = ntohl(packet.tx_ts_sec);
        uint32_t origin_ts_frac = ntohl(packet.tx_ts_frac);

        memset(&packet, 0, sizeof(packet));
        packet.leap_ver_mode = (0x00 << 6) | (0x04 << 3) | 0x04; // NTP Version 4
        packet.stratum = 1;
        packet.poll = 4;
        packet.precision = -6;

        packet.root_delay = htonl(1 << 16); // 1 second
        packet.root_dispersion = htonl(1 << 16); // 1 second

        packet.ref_id = htonl(0x47505300); // "GPS"

        // 获取参考时间戳和发送时间戳
        uint64_t ref_ts = get_ntp_timestamp();
        uint64_t tx_ts = get_ntp_timestamp();

        packet.ref_ts_sec = htonl((uint32_t)(ref_ts >> 32));
        packet.ref_ts_frac = htonl((uint32_t)(ref_ts & 0xFFFFFFFF));

        packet.origin_ts_sec = htonl(origin_ts_sec);
        packet.origin_ts_frac = htonl(origin_ts_frac);

        packet.recv_ts_sec = htonl((uint32_t)(recv_ts >> 32));
        packet.recv_ts_frac = htonl((uint32_t)(recv_ts & 0xFFFFFFFF));

        packet.tx_ts_sec = htonl((uint32_t)(tx_ts >> 32));
        packet.tx_ts_frac = htonl((uint32_t)(tx_ts & 0xFFFFFFFF));

        // 发送响应
        if (sendto(sockfd, &packet, sizeof(packet), 0, (sockaddr*)&client_addr, client_len) == -1) {
            cerr << "Error: Unable to send data." << endl;
            continue;
        }
    }

    close(sockfd);
    return 0;
}
