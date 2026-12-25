// Module:  LOG4CPLUS
// File:    loggingserver.cxx
// Created: 5/2003
// Author:  Tad E. Smith
//
//
// Copyright 2003-2015 Tad E. Smith
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#include <cstdlib>
#include <list>
#include <iostream>
#include <log4cplus/configurator.h>
#include <log4cplus/socketappender.h>
#include <log4cplus/helpers/socket.h>
#include <log4cplus/thread/threads.h>
#include <log4cplus/spi/loggingevent.h>
#include <log4cplus/logger.h>
#include <log4cplus/thread/syncprims.h>
#include <log4cplus/loggingmacros.h>
#include <log4cplus/fileappender.h>
#include <log4cplus/layout.h>
//#include <log4cplus/layout/patternlayout.h>

#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <cstring>
#include <unistd.h>
#include <csignal>
#include <sys/stat.h>

namespace loggingserver
{


typedef std::list<log4cplus::thread::AbstractThreadPtr> ThreadQueueType;


class ReaperThread
    : public log4cplus::thread::AbstractThread
{
public:
    ReaperThread (log4cplus::thread::Mutex & mtx_,
        log4cplus::thread::ManualResetEvent & ev_,
        ThreadQueueType & queue_)
        : mtx (mtx_)
        , ev (ev_)
        , queue (queue_)
        , stop (false)
    { }

    virtual
    ~ReaperThread ()
    { }

    virtual void run ();

    void signal_exit ();

private:
    log4cplus::thread::Mutex & mtx;
    log4cplus::thread::ManualResetEvent & ev;
    ThreadQueueType & queue;
    bool stop;
};


typedef log4cplus::helpers::SharedObjectPtr<ReaperThread> ReaperThreadPtr;


void
ReaperThread::signal_exit ()
{
    log4cplus::thread::MutexGuard guard (mtx);
    stop = true;
    ev.signal ();
}


void
ReaperThread::run ()
{
    ThreadQueueType q;

    while (true)
    {
        ev.timed_wait (30 * 1000);

        {
            log4cplus::thread::MutexGuard guard (mtx);

            // Check exit condition as the very first thing.
            if (stop)
            {
                std::cout << "Reaper thread is stopping..." << std::endl;
                return;
            }

            ev.reset ();
            q.swap (queue);
        }

        if (! q.empty ())
        {
            std::cout << "Reaper thread is reaping " << q.size () << " threads."
                      << std::endl;

            for (ThreadQueueType::iterator it = q.begin (), end_it = q.end ();
                 it != end_it; ++it)
            {
                AbstractThread & t = **it;
                t.join ();
            }

            q.clear ();
        }
    }
}



/**
   This class wraps ReaperThread thread and its queue.
 */
class Reaper
{
public:
    Reaper ()
    {
        reaper_thread = ReaperThreadPtr (new ReaperThread (mtx, ev, queue));
        reaper_thread->start ();
    }

    ~Reaper ()
    {
        reaper_thread->signal_exit ();
        reaper_thread->join ();
    }

    void visit (log4cplus::thread::AbstractThreadPtr const & thread_ptr);

private:
    log4cplus::thread::Mutex mtx;
    log4cplus::thread::ManualResetEvent ev;
    ThreadQueueType queue;
    ReaperThreadPtr reaper_thread;
};


void
Reaper::visit (log4cplus::thread::AbstractThreadPtr const & thread_ptr)
{
    log4cplus::thread::MutexGuard guard (mtx);
    queue.push_back (thread_ptr);
    ev.signal ();
}




class ClientThread
    : public log4cplus::thread::AbstractThread
{
public:
    ClientThread(log4cplus::helpers::Socket clientsock_, Reaper & reaper_)
        : self_reference (log4cplus::thread::AbstractThreadPtr (this))
        , clientsock(clientsock_)
        , reaper (reaper_)
    {
        std::cout << "Received a client connection!!!!" << std::endl;
    }

    ~ClientThread()
    {
        std::cout << "Client connection closed." << std::endl;
    }

    virtual void run();

private:
    log4cplus::thread::AbstractThreadPtr self_reference;
    log4cplus::helpers::Socket clientsock;
    Reaper & reaper;
};


void
loggingserver::ClientThread::run()
{
    try
    {
        while (1)
        {
            if (!clientsock.isOpen())
                break;

            log4cplus::helpers::SocketBuffer msgSizeBuffer(sizeof(unsigned int));
            if (!clientsock.read(msgSizeBuffer))
                break;

            unsigned int msgSize = msgSizeBuffer.readInt();

            log4cplus::helpers::SocketBuffer buffer(msgSize);
            if (!clientsock.read(buffer))
                break;

            log4cplus::spi::InternalLoggingEvent event
                = log4cplus::helpers::readFromBuffer(buffer);
            log4cplus::Logger logger
                = log4cplus::Logger::getInstance(event.getLoggerName());
            logger.callAppenders(event);
        }
    }
    catch (...)
    {
        reaper.visit (self_reference);
        self_reference = log4cplus::thread::AbstractThreadPtr ();
        throw;
    }

    reaper.visit (self_reference);
    self_reference = log4cplus::thread::AbstractThreadPtr ();
}

} // namespace loggingserver

#include <dirent.h>
static bool isDirectoryMounted(const std::string& directory) {
        if (directory.empty()) {
            return false;
        }

        std::ifstream mountsFile("/proc/mounts");
        if (!mountsFile.is_open()) {
            std::cerr << "Failed to open /proc/mounts" << std::endl;
            return false;
        }

        std::string line;
        while (std::getline(mountsFile, line)) {
            std::istringstream iss(line);
            std::string device, mountPoint, fstype, options;

            // 解析 /proc/mounts 的格式：device mountpoint fstype options dump pass
            if (iss >> device >> mountPoint >> fstype >> options) {
                // 精确匹配挂载点
                if (mountPoint == directory) {
                    std::cout << "Found mount: " << device << " on " << mountPoint
                              << " type " << fstype << std::endl;
                    return true;
                }
            }
        }

        return false;
    }

void delete_old_logs(){
    std::string cmd = "find /home/root/app/video/disk1/logs -mtime +30 -exec rm -f {} +";
    printf("%s\n", cmd.c_str());
    system(cmd.c_str());
}

int
main(int argc, char** argv)
{
    if(argc < 2) {
        std::cout << "Usage: ipaddr port" << std::endl;
        return 1;
    }

    std::string multicastGroup = argv[1];
    int port = std::atoi(argv[2]);

    log4cplus::initialize ();

    std::string mount_point = "/home/root/app/video/disk1";
    std::string log_path = mount_point + "/" + "logs";
    std::string log_file = /*log_path + "/"  + */"cmon.log";
    std::string log_file_pattern = /*log_path + "/" + */"cmon.%d{%Y-%m-%d-%H-%M}.log";

    while(true){
        bool mounted = isDirectoryMounted(mount_point);
        if(mounted){
            break;
        }
        else{
            printf("not mounted\n");
            sleep(1);
        }
    };

    while(true){
        if(access(log_path.c_str(), F_OK) == 0){
            break;
        }
        else{
            mkdir(log_path.c_str(), 0755);
            sleep(1);
        }
    }

    if(chdir(log_path.c_str()) != 0){
        printf("chdir failed %d\n", errno);
    }

    delete_old_logs();

    // 创建文件 appender
    log4cplus::SharedAppenderPtr appender(
        new log4cplus::DailyRollingFileAppender(
            LOG4CPLUS_TEXT(log_file.c_str()),   // 基础文件名
            log4cplus::HOURLY,           // 滚动频率：每天
            true,                       // 立即刷新
            10                        // 最大保留30个文件
        )
    );

//    log4cplus::SharedAppenderPtr appender(
//        new log4cplus::TimeBasedRollingFileAppender(
//            LOG4CPLUS_TEXT(log_file.c_str()),              // 基础文件名
//            LOG4CPLUS_TEXT(log_file_pattern.c_str()), // 滚动文件名模式
//                    10,                    // 最大保留10个文件
//                                true,                  // 启动时清理历史文件（推荐设为true）
//                                true,                  // 立即刷新
//                                true,                  // 自动创建目录
//                                false                  // 不在关闭时滚动（避免产生空文件）
//        )
//    );

//    log4cplus::SharedAppenderPtr appender(
//        new log4cplus::TimeBasedRollingFileAppender(
//            LOG4CPLUS_TEXT(log_file_pattern.c_str()),  // 明确的时间模式
//            log4cplus::MINUTELY,    // 每分钟滚动
//            true,                   // 立即刷新
//            10,                     // 最大10个文件
//            true,                   // 创建目录
//            true                    // 启用文件清理
//        )
//    );

    // 设置布局（pattern）
    std::auto_ptr<log4cplus::Layout> layout(
        new log4cplus::PatternLayout(LOG4CPLUS_TEXT("[%d{%Y-%m-%d %H:%M:%S}] [%c] - %m"))
    );
    appender->setLayout(layout);

    std::cout << "log save to " << log_file << std::endl;

    // 将 appender 加到 root logger，并设置日志级别
    log4cplus::Logger root = log4cplus::Logger::getRoot();
    root.removeAllAppenders();
    root.addAppender(appender);
    root.setLogLevel(log4cplus::INFO_LOG_LEVEL);

    // use config file
    // const log4cplus::tstring configFile = LOG4CPLUS_C_STR_TO_TSTRING(argv[3]);
    // log4cplus::PropertyConfigurator config(configFile);
    // config.configure();

    // Create UDP socket (Linux/BSD)
    int sockfd = socket(AF_INET, SOCK_DGRAM, 0);
    if (sockfd < 0) {
        std::cerr << "Could not create UDP socket." << std::endl;
        return 2;
    }

    // 设置地址重用选项（重要：允许多个进程绑定相同组播地址）
    int reuse = 1;
    if (setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) < 0) {
        std::cerr << "setsockopt SO_REUSEADDR failed" << std::endl;
        ::close(sockfd);
        return false;
    }

    struct sockaddr_in servaddr;
    std::memset(&servaddr, 0, sizeof(servaddr));
    servaddr.sin_family = AF_INET;
    servaddr.sin_addr.s_addr = htonl(INADDR_ANY);
    servaddr.sin_port = htons(static_cast<uint16_t>(port));

    if (::bind(sockfd, reinterpret_cast<struct sockaddr*>(&servaddr),
               sizeof(servaddr)) < 0) {
        std::cerr << "Could not bind UDP socket to port " << port
                  << ". Maybe port is already in use." << std::endl;
        ::close(sockfd);
        return 3;
    }

    // 加入组播组
    struct ip_mreq mreq;
    mreq.imr_multiaddr.s_addr = inet_addr(multicastGroup.c_str());  // 组播组地址
    mreq.imr_interface.s_addr = htonl(INADDR_ANY);          // 使用默认网络接口

    if (setsockopt(sockfd, IPPROTO_IP, IP_ADD_MEMBERSHIP,
                   &mreq, sizeof(mreq)) < 0) {
        std::cerr << "Could not join multicast group: " << multicastGroup << ",errno " << errno << std::endl;
        ::close(sockfd);
        return false;
    }

    std::cout << "UDP Multicast server listening on port " << port
              << ", joined group: " << multicastGroup << std::endl;

    loggingserver::Reaper reaper;

    // handle Ctrl-C to exit cleanly
    static volatile sig_atomic_t keep_running = 1;
    auto sigint_handler = [](int){ keep_running = 0; };
//    std::signal(SIGINT, sigint_handler);

    const size_t MAX_DATAGRAM = 1 * 1024;
    log4cplus::helpers::SocketBuffer buffer(MAX_DATAGRAM);

    while (keep_running)
    {
        struct sockaddr_in cliaddr;
        socklen_t clilen = sizeof(cliaddr);
        char* pos = buffer.getBuffer();

        ssize_t n = ::recvfrom(sockfd, pos, MAX_DATAGRAM, 0,
                               reinterpret_cast<struct sockaddr*>(&cliaddr), &clilen);
        if (n < 0) {
            // interrupted by signal?
            if (errno == EINTR) continue;
            std::perror("recvfrom");
            break;
        }
        if (n == 0) continue;

        char clientIP[INET_ADDRSTRLEN];

        const char* ipStr = inet_ntop(AF_INET, &cliaddr.sin_addr,
                                     clientIP, sizeof(clientIP));

        std::string hostname = ipStr;
        //std::cout << "receive data from " << ipStr << ": " << pos << std::endl;
        log4cplus::Logger logger = log4cplus::Logger::getInstance(hostname.c_str());

        LOG4CPLUS_INFO(logger, pos);
        memset(pos, 0, MAX_DATAGRAM);
    }


    ::close(sockfd);

    std::cout << "Shutting down logging server..." << std::endl;
    log4cplus::Logger::shutdown();

    return 0;
}
