/*
 * LogServer.h
 *
 *  Created on: 2023-xx-xx
 *      Author: root
 */

#ifndef LOGSERVER_H_
#define LOGSERVER_H_

#include <string>
#include <thread>
#include <vector>
#include <mutex>
#include <atomic>
#include "log/log4cplus/helpers/socket.h"

class LogServer {
public:
    /**
     * 构造函数
     * @param port 服务器监听端口
     * @param logFilePath 日志文件保存路径，如果为空则只输出到控制台
     */
    LogServer(unsigned short port, const std::string& logFilePath = "");
    
    /**
     * 析构函数
     */
    ~LogServer();
    
    /**
     * 启动日志服务器
     * @return 启动成功返回true，否则返回false
     */
    bool Start();
    
    /**
     * 停止日志服务器
     */
    void Stop();

private:
    /**
     * 初始化日志系统
     */
    void InitializeLogger();
    
    /**
     * 接受客户端连接的主循环
     */
    void AcceptLoop();
    
    /**
     * 处理单个客户端连接
     * @param socket 客户端socket
     */
    void HandleClient(log4cplus::helpers::Socket socket);

private:
    unsigned short port_; ///< 服务器监听端口
    std::atomic<bool> running_; ///< 服务器运行状态
    log4cplus::helpers::ServerSocket* serverSocket_; ///< 服务器socket
    std::thread acceptThread_; ///< 接受连接的线程
    std::vector<std::thread> clientThreads_; ///< 客户端处理线程列表
    std::mutex clientThreadsMutex_; ///< 客户端线程列表的互斥锁
    std::string logFilePath_; ///< 日志文件路径
};

#endif /* LOGSERVER_H_ */