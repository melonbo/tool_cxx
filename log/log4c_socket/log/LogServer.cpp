/*
 * LogServer.cpp
 *
 *  Created on: 2023-xx-xx
 *      Author: root
 */

#include "log/log4cplus/logger.h"
#include "log/log4cplus/fileappender.h"
#include "log/log4cplus/layout.h"
#include "log/log4cplus/consoleappender.h"
#include "log/log4cplus/helpers/socket.h"
#include "log/log4cplus/helpers/socketbuffer.h"
#include "log/log4cplus/spi/loggingevent.h"
#include <iostream>
#include <thread>
#include <vector>
#include <mutex>
#include <atomic>

using namespace log4cplus;
using namespace log4cplus::helpers;
using namespace log4cplus::spi;
using namespace std;

class LogServer {
public:
    LogServer(unsigned short port, const string& logFilePath = "")
        : port_(port), running_(false), logFilePath_(logFilePath) {
    }

    ~LogServer() {
        Stop();
    }

    bool Start() {
        if (running_) {
            cout << "Log server is already running" << endl;
            return false;
        }

        // 初始化日志系统
        InitializeLogger();

        try {
            // 创建服务器socket
            serverSocket_ = new ServerSocket(port_);
            running_ = true;

            // 启动主线程接受连接
            acceptThread_ = std::thread(&LogServer::AcceptLoop, this);
            
            cout << "Log server started successfully, listening on port " << port_ << endl;
            return true;
        }
        catch (const exception& e) {
            cerr << "Failed to start log server: " << e.what() << endl;
            running_ = false;
            return false;
        }
    }

    void Stop() {
        if (!running_) {
            return;
        }

        running_ = false;
        serverSocket_->interruptAccept();

        if (acceptThread_.joinable()) {
            acceptThread_.join();
        }

        // 等待所有客户端线程结束
        {   
            lock_guard<mutex> lock(clientThreadsMutex_);
            for (auto& t : clientThreads_) {
                if (t.joinable()) {
                    t.join();
                }
            }
            clientThreads_.clear();
        }

        delete serverSocket_;
        serverSocket_ = nullptr;

        cout << "Log server stopped" << endl;
    }

private:
    void InitializeLogger() {
        // 创建控制台appender
        SharedAppenderPtr consoleAppender(new ConsoleAppender());
        consoleAppender->setName("console");
        string consoleFormat = "[%D] [%p] [%m] %n";
        auto_ptr<Layout> consoleLayout(new PatternLayout(consoleFormat));
        consoleAppender->setLayout(consoleLayout);
        
        Logger::getRoot().addAppender(consoleAppender);

        // 如果指定了日志文件路径，创建文件appender
        if (!logFilePath_.empty()) {
            SharedAppenderPtr fileAppender(new RollingFileAppender(logFilePath_, 1024*1024*100, 10, true));
            fileAppender->setName("file");
            string fileFormat = "[%D] [%p] [%m] %n";
            auto_ptr<Layout> fileLayout(new PatternLayout(fileFormat));
            fileAppender->setLayout(fileLayout);
            
            Logger::getRoot().addAppender(fileAppender);
        }
    }

    void AcceptLoop() {
        while (running_) {
            try {
                // 接受客户端连接
                Socket clientSocket = serverSocket_->accept();
                
                if (running_) {
                    // 为每个客户端创建一个线程处理
                    lock_guard<mutex> lock(clientThreadsMutex_);
                    clientThreads_.push_back(std::thread(&LogServer::HandleClient, this, move(clientSocket)));
                }
            }
            catch (const SocketException& e) {
                if (running_) { // 只有在服务器运行时才报告错误
                    cerr << "Socket accept error: " << e.what() << endl;
                }
            }
        }
    }

    void HandleClient(Socket socket) {
        try {
            cout << "Client connected" << endl;
            
            while (running_) {
                // 读取日志事件
                SocketBuffer buffer(8192); // 8KB缓冲区
                long bytesRead = socket.read(buffer);
                
                if (bytesRead <= 0) {
                    break; // 连接关闭或错误
                }
                
                // 处理接收到的日志事件
                buffer.setPosition(0);
                InternalLoggingEvent event = readFromBuffer(buffer);
                
                // 输出日志
                switch (event.getLogLevel()) {
                    case DEBUG_LOG_LEVEL:
                        LOG4CPLUS_DEBUG(Logger::getRoot(), event.getMessage());
                        break;
                    case INFO_LOG_LEVEL:
                        LOG4CPLUS_INFO(Logger::getRoot(), event.getMessage());
                        break;
                    case WARN_LOG_LEVEL:
                        LOG4CPLUS_WARN(Logger::getRoot(), event.getMessage());
                        break;
                    case ERROR_LOG_LEVEL:
                        LOG4CPLUS_ERROR(Logger::getRoot(), event.getMessage());
                        break;
                    case FATAL_LOG_LEVEL:
                        LOG4CPLUS_FATAL(Logger::getRoot(), event.getMessage());
                        break;
                    default:
                        LOG4CPLUS_INFO(Logger::getRoot(), event.getMessage());
                        break;
                }
            }
        }
        catch (const exception& e) {
            cerr << "Client handler error: " << e.what() << endl;
        }
        
        socket.close();
        cout << "Client disconnected" << endl;
    }

private:
    unsigned short port_;
    atomic<bool> running_;
    ServerSocket* serverSocket_;
    std::thread acceptThread_;
    vector<std::thread> clientThreads_;
    mutex clientThreadsMutex_;
    string logFilePath_;
};

int mains(int argc, char* argv[]) {
    unsigned short port = 9000; // 默认端口
    string logFilePath = "logserver.log"; // 默认日志文件

    // 解析命令行参数
    if (argc > 1) {
        port = static_cast<unsigned short>(atoi(argv[1]));
    }
    if (argc > 2) {
        logFilePath = argv[2];
    }

    cout << "Starting log server on port " << port << endl;
    cout << "Log will be saved to " << logFilePath << endl;
    
    LogServer server(port, logFilePath);
    
    if (server.Start()) {
        cout << "Press Ctrl+C to stop the server" << endl;
        
        // 等待用户中断
        while (true) {
            this_thread::sleep_for(chrono::seconds(1));
        }
    }
    
    return 0;
}
