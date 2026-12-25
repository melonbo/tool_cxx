#include <iostream>
#include <string>
#include <cstring>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>

using namespace std;
#define LOCAL_PORT 19999  // 固定本地发送端口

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
    
    //固定端口发送
    struct sockaddr_in local_addr;
    memset(&local_addr, 0, sizeof(local_addr));
    local_addr.sin_family = AF_INET;
    local_addr.sin_addr.s_addr = htonl(INADDR_ANY);  // 任意本地IP
    local_addr.sin_port = htons(LOCAL_PORT);         // 固定端口号

    if (bind(sockfd, (struct sockaddr*)&local_addr, sizeof(local_addr)) < 0)
    {
        cerr << "Bind port " << LOCAL_PORT << " failed: " << strerror(errno) << endl;
        close(sockfd);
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

    // 从标准输入读取数据并发送
    string line;
    while (getline(cin, line))
    {
        // 添加换行符，因为getline会移除它
        line += "\n";
        
        int bytes_sent = sendto(sockfd, line.c_str(), line.length(), 0,
                               (struct sockaddr*)&dest_addr, sizeof(dest_addr));
        
        if (bytes_sent < 0)
        {
            cerr << "Send failed: " << strerror(errno) << endl;
            break;
        }
    }

    // 清理资源
    close(sockfd);
    
    return 0;
}
