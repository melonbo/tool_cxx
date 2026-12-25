#include <string>
#include <iostream>
#include <cstring>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>
#include <sstream>
#include <vector>
#include <iomanip>
#include <errno.h>
using namespace std;


void sendMessage(const unsigned char *data, int size, const std::string& server_ip, int server_port) {
    int sockfd;
    struct sockaddr_in server_addr;

    // 创建Socket
    if ((sockfd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)) == -1) {
        std::cerr << "Error: Unable to create socket." << std::endl;
        return;
    }

    // 设置本地地址
    struct sockaddr_in local_addr;
    memset(&local_addr, 0, sizeof(local_addr)); // 清零结构体

    local_addr.sin_family = AF_INET; // IPv4
    local_addr.sin_addr.s_addr = inet_addr("172.16.42.99");; // 接受来自任何地址
    local_addr.sin_port = htons(9000); // 本地端口9000

    // 绑定socket
    if (bind(sockfd, (struct sockaddr *)&local_addr, sizeof(local_addr)) == -1) {
        std::cout << "Error: Unable to bind socket." << std::endl;
        close(sockfd); // 关闭套接字
        return;
    }

    const int ttl = 64;
    if (setsockopt(sockfd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof(ttl)) < 0) {
        printf("set udp socket ttl error %d\n", errno);
    }

    int ttls;
    socklen_t ttl_len = sizeof(ttls);
    if (getsockopt(sockfd, IPPROTO_IP, IP_TTL, &ttls, &ttl_len) < 0) {
        printf("get 2 udp socket ttl error %d\n", errno);
        close(sockfd);
        exit(EXIT_FAILURE);
    }
    printf("get udp socket ttl num %d\n", ttls);

    // 设置服务器地址和端口
    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_port = htons(server_port);
    if (inet_pton(AF_INET, server_ip.c_str(), &server_addr.sin_addr) <= 0) {
        std::cerr << "Error: Invalid server IP address." << std::endl;
        close(sockfd);
        return;
    }

    // 发送消息
    if (sendto(sockfd, data, size, 0, (struct sockaddr*)&server_addr, sizeof(server_addr)) == -1) {
        std::cerr << "Error: Unable to send message." << " errno " << errno << std::endl;
    } else {
        std::cout << "Message sent successfully." << std::endl;
    }

    // 关闭Socket
    close(sockfd);
}

int main()
{
    std::string init_data = "7e8100fa01000000020902ac1007791805190e200a01000104010000000000";

    while(true)
    {
        sendMessage((uint8_t*)init_data.c_str(), init_data.length(), "239.0.0.1", 9000);
        sleep(1);
    }

    return 0;
}

