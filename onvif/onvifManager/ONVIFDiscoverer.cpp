// ONVIFDiscoverer.cpp
#include "ONVIFDiscoverer.h"
#include <iostream>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <cstring>

ONVIFDiscoverer::ONVIFDiscoverer() {
    // 创建UDP socket
    udp_socket_ = socket(AF_INET, SOCK_DGRAM, 0);
    if (udp_socket_ < 0) {
        std::cerr << "Failed to create socket" << std::endl;
        return;
    }
    
    // 设置socket选项
    int reuse = 1;
    setsockopt(udp_socket_, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
    
    // 设置多播地址
    memset(&multicast_addr_, 0, sizeof(multicast_addr_));
    multicast_addr_.sin_family = AF_INET;
    multicast_addr_.sin_port = htons(3702);
    multicast_addr_.sin_addr.s_addr = inet_addr("239.255.255.250");
}

ONVIFDiscoverer::~ONVIFDiscoverer() {
    stopContinuousDiscovery();
    if (udp_socket_ >= 0) {
        close(udp_socket_);
    }
}

std::vector<DeviceInfo> ONVIFDiscoverer::discover(int timeout) {
    std::vector<DeviceInfo> found_devices;
    
    // 发送Probe消息
    const char* probe_msg = 
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
        "<e:Envelope xmlns:e=\"http://www.w3.org/2003/05/soap-envelope\" "
                   "xmlns:w=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\" "
                   "xmlns:d=\"http://schemas.xmlsoap.org/ws/2005/04/discovery\" "
                   "xmlns:dn=\"http://www.onvif.org/ver10/network/wsdl\">"
        "<e:Header>"
        "  <w:MessageID>uuid:84ede3de-7dec-11d0-c360-0123456789ab</w:MessageID>"
        "  <w:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>"
        "  <w:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action>"
        "</e:Header>"
        "<e:Body>"
        "  <d:Probe>"
        "    <d:Types>dn:NetworkVideoTransmitter</d:Types>"
        "  </d:Probe>"
        "</e:Body>"
        "</e:Envelope>";
    
    ssize_t sent = sendto(udp_socket_, probe_msg, strlen(probe_msg), 0,
                         (struct sockaddr*)&multicast_addr_, sizeof(multicast_addr_));
    
    if (sent < 0) {
        std::cerr << "Failed to send probe" << std::endl;
        return found_devices;
    }
    
    // 设置接收超时
    struct timeval tv;
    tv.tv_sec = timeout;
    tv.tv_usec = 0;
    setsockopt(udp_socket_, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    
    // 接收响应
    char buffer[4096];
    sockaddr_in sender_addr;
    socklen_t sender_len = sizeof(sender_addr);
    
    auto end_time = std::chrono::steady_clock::now() + std::chrono::seconds(timeout);
    
    while (std::chrono::steady_clock::now() < end_time) {
        ssize_t received = recvfrom(udp_socket_, buffer, sizeof(buffer) - 1, 0,
                                   (struct sockaddr*)&sender_addr, &sender_len);
        
        if (received > 0) {
            buffer[received] = '\0';
            
            DeviceInfo device;
            if (parseProbeResponse(buffer, device)) {
                // 获取设备详情
                if (getDeviceCapabilities(device) && getDeviceProfiles(device)) {
                    device.ip = inet_ntoa(sender_addr.sin_addr);
                    found_devices.push_back(device);
                    
                    if (on_device_found_) {
                        on_device_found_(device);
                    }
                }
            }
        }
    }
    
    return found_devices;
}

void ONVIFDiscoverer::startContinuousDiscovery(int interval) {
    if (discovery_running_) {
        return;
    }
    
    discovery_interval_ = interval;
    discovery_running_ = true;
    discovery_thread_ = std::thread(&ONVIFDiscoverer::discoveryThread, this);
}

void ONVIFDiscoverer::stopContinuousDiscovery() {
    discovery_running_ = false;
    if (discovery_thread_.joinable()) {
        discovery_thread_.join();
    }
}

void ONVIFDiscoverer::discoveryThread() {
    while (discovery_running_) {
        // 发现设备
        auto new_devices = discover(discovery_interval_ / 2);
        
        std::lock_guard<std::mutex> lock(devices_mutex_);
        
        // 更新设备状态
        for (auto& new_dev : new_devices) {
            bool found = false;
            for (auto& old_dev : devices_) {
                if (old_dev.ip == new_dev.ip) {
                    // 设备已存在，更新信息
                    old_dev = new_dev;
                    old_dev.online = true;
                    
                    if (on_device_updated_) {
                        on_device_updated_(old_dev);
                    }
                    found = true;
                    break;
                }
            }
            
            if (!found) {
                // 新设备
                new_dev.online = true;
                devices_.push_back(new_dev);
                
                if (on_device_found_) {
                    on_device_found_(new_dev);
                }
            }
        }
        
        // 标记离线设备
        for (auto& dev : devices_) {
            bool still_online = false;
            for (auto& new_dev : new_devices) {
                if (dev.ip == new_dev.ip) {
                    still_online = true;
                    break;
                }
            }
            
            if (!still_online && dev.online) {
                dev.online = false;
                
                if (on_device_lost_) {
                    on_device_lost_(dev);
                }
            }
        }
        
        // 等待下一次发现
        std::this_thread::sleep_for(std::chrono::seconds(discovery_interval_));
    }
}