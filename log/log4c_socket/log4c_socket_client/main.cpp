#include <iostream>
#include <string>
#include <thread>
#include <chrono>
#include <cstring>
#include <stdexcept>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>

#include <log4cplus/configurator.h>
#include <log4cplus/logger.h>
#include <log4cplus/socketappender.h>
#include <log4cplus/asyncappender.h>
#include <log4cplus/layout.h>
#include <log4cplus/loggingmacros.h>

class UdpAppender : public log4cplus::Appender {
public:
    UdpAppender(const log4cplus::tstring &host, unsigned short port)
        : fd_(-1)
    {
        fd_ = ::socket(AF_INET, SOCK_DGRAM, 0);
        if (fd_ < 0) {
            throw std::runtime_error("socket() failed");
        }
        memset(&srv_, 0, sizeof(srv_));
        srv_.sin_family = AF_INET;
        srv_.sin_port = htons(port);

        // 假设 host 是 IPv4 点分十进制
        std::string host_s(host.begin(), host.end());
        if (inet_pton(AF_INET, host_s.c_str(), &srv_.sin_addr) <= 0) {
            ::close(fd_);
            fd_ = -1;
            throw std::runtime_error("inet_pton() failed");
        }
    }

    ~UdpAppender() {
        close();
    }

    void close() override {
        if (fd_ != -1) {
            ::close(fd_);
            fd_ = -1;
        }
        this->closed = true;
    }

    void append(const log4cplus::spi::InternalLoggingEvent &ev) override {
        if (fd_ == -1) return;

        // 直接使用事件里的消息文本（避免依赖缺失的 Layout API）
        log4cplus::tstring ts = ev.getMessage();
        // 若需要包含级别、logger 等，可在此拼接
        std::string msg(ts.begin(), ts.end());
        if (msg.empty() || msg.back() != '\n') {
            msg.push_back('\n');
        }

        ::sendto(fd_, msg.data(), static_cast<socklen_t>(msg.size()), 0,
                 reinterpret_cast<struct sockaddr*>(&srv_), sizeof(srv_));
    }

private:
    int fd_;
    struct sockaddr_in srv_;
};

int main(int argc, char **argv)
{
    if (argc < 3) {
        std::cout << "Usage: loggingclient <host> <port> [async]\n"
                  << "Example: loggingclient 127.0.0.1 5000 async\n";
        return 1;
    }

    const std::string host = argv[1];
    unsigned short port = static_cast<unsigned short>(std::stoi(argv[2]));
    bool use_async = (argc >= 4 && std::string(argv[3]) == "async");

    log4cplus::initialize();

    // root console appender so local messages show too
    log4cplus::Logger root = log4cplus::Logger::getRoot();

    // Create socket appender to remote logging server
    log4cplus::tstring thost = LOG4CPLUS_C_STR_TO_TSTRING(host.c_str());
    //log4cplus::helpers::SharedObjectPtr<log4cplus::Appender> sa(new log4cplus::SocketAppender(thost, port));
    log4cplus::helpers::SharedObjectPtr<log4cplus::Appender> sa(new UdpAppender(thost, port));
    sa->setName(LOG4CPLUS_TEXT("RemoteSocketAppender"));
    sa->setLayout(std::auto_ptr<log4cplus::Layout>(
        new log4cplus::PatternLayout(LOG4CPLUS_TEXT("%D{%Y-%m-%d %H:%M:%S} %-5p %c - %m"))));

    root.addAppender(sa);

    log4cplus::Logger logger = log4cplus::Logger::getInstance(LOG4CPLUS_TEXT("client"));

    // Send some example messages
    for (int i = 0; i < 50; ++i) {
        LOG4CPLUS_INFO(logger, "Test log message #" << i << " to " << host << ":" << port);
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }

    // Give async appender time to flush (if used)
    std::this_thread::sleep_for(std::chrono::seconds(1));

    log4cplus::Logger::shutdown();
    return 0;
}
