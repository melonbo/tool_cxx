#include "mainwindow.h"
#include "libssh2.h"
#include <iostream>
#include <QApplication>
#include <QObject>


int sshConnect(const char* host, const char* username, const char* password) {
    int rc;

    // 初始化 libssh2 库
    rc = libssh2_init(0);
    if (rc != 0) {
        std::cerr << "Failed to initialize libssh2." << std::endl;
        return rc;
    }

    // 创建一个会话
    LIBSSH2_SESSION* session = libssh2_session_init();
    if (!session) {
        std::cerr << "Failed to initialize session." << std::endl;
        return -1;
    }

    // 设置日志输出级别
    libssh2_trace(session, 0b111111111);

    // 连接到远程主机
    rc = libssh2_session_startup(session, 0);
    if (rc) {
        std::cerr << "Failed to establish SSH session. rc " << rc << std::endl;
        // 获取详细错误信息
        int lastError = libssh2_session_last_errno(session);
        char* errorDesc = nullptr;
        libssh2_session_last_error(session, &errorDesc, nullptr, 0);

        // 输出错误信息
        std::cerr << "libssh2_session_startup failed with error code " << lastError << ": " << errorDesc << std::endl;

        return rc;
    }

    // 进行身份验证
    if (libssh2_userauth_password(session, username, password)) {
        std::cerr << "Authentication failed." << std::endl;
        return -1;
    }

    std::cout << "Authentication succeeded." << std::endl;

    // 在这里，你可以执行其他操作，比如执行命令、传输文件等。

    // 关闭会话
    libssh2_session_disconnect(session, "Normal Shutdown, Thank you for playing");
    libssh2_session_free(session);

    // 关闭 libssh2 库
    libssh2_exit();

    return 0;
}


int main(int argc, char *argv[])
{
    QApplication a(argc, argv);
    // ssh_login();
    sshConnect("172.16.7.121", "root", "");
    exit(0);
    MainWindow w;
    w.show();
    return a.exec();
}
