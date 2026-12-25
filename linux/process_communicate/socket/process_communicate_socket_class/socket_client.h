#ifndef SOCKET_CLIENT_H
#define SOCKET_CLIENT_H

#include <iostream>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <cstring>
#include <cstdlib>

// 客户端类（子进程）
class Client {
public:
    Client(const char *socket_path) {
        // 创建 Unix 域套接字
        client_sock = socket(AF_UNIX, SOCK_STREAM, 0);
        if (client_sock == -1) {
            perror("socket");
            exit(1);
        }

        // 设置服务器地址
        memset(&server_addr, 0, sizeof(server_addr));
        server_addr.sun_family = AF_UNIX;
        strncpy(server_addr.sun_path, socket_path, sizeof(server_addr.sun_path) - 1);
    }

    void run() {
        // 连接到服务器
        if (connect(client_sock, (struct sockaddr *)&server_addr, sizeof(server_addr)) == -1) {
            perror("connect");
            exit(1);
        }

        const char *message = "Hello from client!";
        // 发送消息给服务器
        send(client_sock, message, strlen(message), 0);
        std::cout << "Sent to server: " << message << std::endl;

        // 接收服务器的响应
        char buffer[256];
        ssize_t len = recv(client_sock, buffer, sizeof(buffer) - 1, 0);
        if (len == -1) {
            perror("recv");
            exit(1);
        }

        buffer[len] = '\0';  // Null-terminate the string
        std::cout << "Received from server: " << buffer << std::endl;

        // 关闭套接字
        close(client_sock);
    }

private:
    int client_sock;
    struct sockaddr_un server_addr;
};

#endif // SOCKET_CLIENT_H
