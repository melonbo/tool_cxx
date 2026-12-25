#ifndef SOCKET_SERVER_H
#define SOCKET_SERVER_H

#include <iostream>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <cstring>
#include <cstdlib>

#define SOCKET_PATH "/tmp/communication_socket"

// 服务器类（父进程）
class Server {
public:
    Server(const char *socket_path) {
        // 创建 Unix 域套接字
        server_sock = socket(AF_UNIX, SOCK_STREAM, 0);
        if (server_sock == -1) {
            perror("socket");
            exit(1);
        }

        // 设置服务器地址
        memset(&server_addr, 0, sizeof(server_addr));
        server_addr.sun_family = AF_UNIX;
        strncpy(server_addr.sun_path, socket_path, sizeof(server_addr.sun_path) - 1);

        // 删除旧的套接字文件（如果存在）
        unlink(socket_path);

        // 绑定套接字到地址
        if (bind(server_sock, (struct sockaddr *)&server_addr, sizeof(server_addr)) == -1) {
            perror("bind");
            exit(1);
        }

        // 监听套接字
        if (listen(server_sock, 1) == -1) {
            perror("listen");
            exit(1);
        }
    }

    void run() {
        std::cout << "Server waiting for connection..." << std::endl;

        // 等待客户端连接
        client_sock = accept(server_sock, nullptr, nullptr);
        if (client_sock == -1) {
            perror("accept");
            exit(1);
        }

        std::cout << "Client connected, receiving message..." << std::endl;

        // 接收客户端发送的消息
        char buffer[256];
        ssize_t len = recv(client_sock, buffer, sizeof(buffer) - 1, 0);
        if (len == -1) {
            perror("recv");
            exit(1);
        }

        buffer[len] = '\0';  // Null-terminate the string
        std::cout << "Received from client: " << buffer << std::endl;

        // 向客户端发送响应
        const char *response = "Message received by server!";
        send(client_sock, response, strlen(response), 0);

        // 关闭套接字
        close(client_sock);
        close(server_sock);
        unlink(SOCKET_PATH);
    }

private:
    int server_sock, client_sock;
    struct sockaddr_un server_addr;
};

#endif // SOCKET_SERVER_H
