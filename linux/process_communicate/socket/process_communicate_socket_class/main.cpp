#include <iostream>
#include <sys/types.h>
#include <unistd.h>
#include <socket_client.h>
#include <socket_server.h>

#define SOCKET_PATH "/tmp/communication_socket"

int main() {
    pid_t pid;

    // 创建服务器对象（父进程）
    Server server(SOCKET_PATH);

    // 创建子进程
    pid = fork();
    if (pid < 0) {
        // 创建进程失败
        std::cerr << "Fork failed!" << std::endl;
        exit(1);
    } else if (pid > 0) {
        // 父进程执行服务器代码
        server.run();
    } else {
        // 子进程执行客户端代码
        Client client(SOCKET_PATH);
        client.run();
        exit(0); // 子进程完成后退出
    }

    return 0;
}
