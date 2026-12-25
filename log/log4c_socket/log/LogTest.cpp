/*
 * LogTest.cpp
 *
 *  Created on: 2023-xx-xx
 *      Author: root
 */

#include "Log4c.h"
#include "LogServer.h"
#include <iostream>
#include <thread>
#include <chrono>

int main(int argc, char* argv[]) {
    // 解析命令行参数
    bool startServer = false;
    bool startClient = false;
    const char* host = "localhost";
    unsigned short port = 9000;
    const char* logPath = "./logs";
    
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-server") == 0) {
            startServer = true;
        } else if (strcmp(argv[i], "-client") == 0) {
            startClient = true;
        } else if (strcmp(argv[i], "-host") == 0 && i + 1 < argc) {
            host = argv[++i];
        } else if (strcmp(argv[i], "-port") == 0 && i + 1 < argc) {
            port = static_cast<unsigned short>(atoi(argv[++i]));
        } else if (strcmp(argv[i], "-path") == 0 && i + 1 < argc) {
            logPath = argv[++i];
        } else if (strcmp(argv[i], "-help") == 0 || strcmp(argv[i], "--help") == 0) {
            std::cout << "Usage: " << argv[0] << " [options]\n"
                      << "Options:\n"
                      << "  -server        Start log server\n"
                      << "  -client        Start log client\n"
                      << "  -host <host>   Log server host (default: localhost)\n"
                      << "  -port <port>   Log server port (default: 9000)\n"
                      << "  -path <path>   Local log file path (default: ./logs)\n"
                      << "  -help          Show this help message\n";
            return 0;
        }
    }
    
    // 如果没有指定启动服务器或客户端，默认启动客户端
    if (!startServer && !startClient) {
        startClient = true;
    }
    
    // 启动日志服务器
    LogServer* server = nullptr;
    if (startServer) {
        std::cout << "Starting log server on port " << port << "..." << std::endl;
        server = new LogServer(port, "server_log.log");
        if (server->Start()) {
            std::cout << "Log server started successfully" << std::endl;
        } else {
            std::cerr << "Failed to start log server" << std::endl;
            delete server;
            server = nullptr;
        }
    }
    
    // 启动日志客户端
    if (startClient) {
        std::cout << "Initializing log client..." << std::endl;
        Log4c logger;
        
        // 启动本地文件日志
        logger.StartLog(const_cast<char*>(logPath));
        std::cout << "Local file logging started" << std::endl;
        
        // 启动网络日志
        logger.StartNetworkLog(host, port, "TestClient");
        std::cout << "Network logging started, sending to " << host << ":" << port << std::endl;
        
        // 发送测试日志
        int count = 0;
        std::cout << "Sending test logs. Press Ctrl+C to stop." << std::endl;
        while (true) {
            count++;
            
            // 不同级别的日志
            logger.Debug(__FILE__, __LINE__, "This is debug log message #%d", count);
            logger.Info(__FILE__, __LINE__, "This is info log message #%d", count);
            logger.Warn(__FILE__, __LINE__, "This is warning log message #%d", count);
            
            // 每10条日志发送一条错误日志
            if (count % 10 == 0) {
                logger.Error(__FILE__, __LINE__, "This is error log message #%d", count);
            }
            
            // 每100条日志发送一条致命错误日志
            if (count % 100 == 0) {
                logger.Fatal(__FILE__, __LINE__, "This is fatal log message #%d", count);
            }
            
            std::cout << "Sent log message #" << count << std::endl;
            std::this_thread::sleep_for(std::chrono::seconds(1));
        }
        
        logger.StopNetworkLog();
    }
    
    // 如果只启动了服务器，等待用户中断
    if (startServer && !startClient && server) {
        std::cout << "Log server running. Press Ctrl+C to stop." << std::endl;
        while (true) {
            std::this_thread::sleep_for(std::chrono::seconds(1));
        }
    }
    
    // 清理资源
    if (server) {
        delete server;
    }
    
    return 0;
}