#include <iostream>
#include <string>
#include <cstring>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>

using namespace std;

unsigned char buf[98];

int main(int argc, char* argv[])
{
    // 检查命令行参数
    if (argc != 3)
    {
        cerr << "Usage: " << argv[0] << " <ip_address> <port>" << endl;
        return 1;
    }

    const char* ip_address = argv[1];
    int port = atoi(argv[2]);

    // 创建UDP套接字
    int sockfd = socket(AF_INET, SOCK_DGRAM, 0);
    if (sockfd < 0)
    {
        cerr << "Socket creation failed: " << strerror(errno) << endl;
        return 1;
    }

    // 设置目标地址
    sockaddr_in dest_addr;
    memset(&dest_addr, 0, sizeof(dest_addr));
    dest_addr.sin_family = AF_INET;
    dest_addr.sin_port = htons(port);

    if (inet_pton(AF_INET, ip_address, &(dest_addr.sin_addr)) <= 0)
    {
        cerr << "Invalid address: " << ip_address << endl;
        close(sockfd);
        return 1;
    }

    buf[0] = 0x7e;
    buf[1] = 0x81;
    buf[98-1] = 0xfe;
    while (true)
    {        
        int bytes_sent = sendto(sockfd, buf, sizeof(buf), 0,
                               (struct sockaddr*)&dest_addr, sizeof(dest_addr));
        
        if (bytes_sent < 0)
        {
            cerr << "Send failed: " << strerror(errno) << endl;
            break;
        }

        usleep(10*1000);
    }

    // 清理资源
    close(sockfd);
    
    return 0;
}

