#include <iostream>
#include <cstring>
#include <cstdlib>
#include <unistd.h>
#include <arpa/inet.h>

int main() {
    const char* server_ip = "172.16.42.229"; // 目标IP地址
    const int server_port = 12345; // 目标端口

    // 创建TCP套接字
    int sockfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sockfd < 0) {
        std::cerr << "Socket creation failed: " << strerror(errno) << std::endl;
        return -1;
    }

    // 设置 TTL 值
    const int ttl = 10; // 要设置的 TTL 值
    if (setsockopt(sockfd, IPPROTO_IP, IP_TTL, &ttl, sizeof(ttl)) < 0) {
        std::cerr << "Setting TTL failed: " << strerror(errno) << std::endl;
        close(sockfd);
        return -1;
    }

    // 定义目标地址结构
    struct sockaddr_in server_addr;
    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_port = htons(server_port); // 转换为网络字节序
    inet_pton(AF_INET, server_ip, &server_addr.sin_addr); // 转换IP地址格式

    // 连接到服务器
    if (connect(sockfd, (struct sockaddr*)&server_addr, sizeof(server_addr)) < 0) {
        std::cerr << "Connection failed: " << strerror(errno) << std::endl;
        close(sockfd);
        return -1;
    }

    // 发送数据
    const char* message = "Hello, Server!";
    ssize_t sent_bytes = send(sockfd, message, strlen(message), 0);
    if (sent_bytes < 0) {
        std::cerr << "Send failed: " << strerror(errno) << std::endl;
    } else {
        std::cout << "Sent " << sent_bytes << " bytes to the server." << std::endl;
    }

    // 关闭套接字
    close(sockfd);
    return 0;
}
