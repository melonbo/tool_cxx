// ONVIFDiscoverer.h
#pragma once

#include <vector>
#include <string>
#include <thread>
#include <mutex>
#include <functional>

struct DeviceInfo {
    std::string id;
    std::string name;
    std::string ip;
    int port = 80;
    std::string username;
    std::string password;
    std::string manufacturer;
    std::string model;
    std::string firmware;
    std::string xaddr;  // ONVIF服务地址
    bool online = false;
    
    // 能力集
    bool hasPTZ = false;
    bool hasAudio = false;
    bool hasEvents = false;
    
    // 流信息
    struct ProfileInfo {
        std::string token;
        std::string name;
        int width = 0;
        int height = 0;
        float fps = 0;
        int bitrate = 0;
        std::string encoding;
        std::string rtspUrl;
    };
    std::vector<ProfileInfo> profiles;
};

class ONVIFDiscoverer {
public:
    using DeviceCallback = std::function<void(const DeviceInfo&)>;
    
    ONVIFDiscoverer();
    ~ONVIFDiscoverer();
    
    // 单次发现
    std::vector<DeviceInfo> discover(int timeout = 5);
    
    // 持续发现
    void startContinuousDiscovery(int interval = 30);
    void stopContinuousDiscovery();
    
    // 设置回调
    void setOnDeviceFound(DeviceCallback callback);
    void setOnDeviceLost(DeviceCallback callback);
    void setOnDeviceUpdated(DeviceCallback callback);
    
    // 手动添加设备
    bool addDevice(const std::string& ip, 
                   const std::string& username = "", 
                   const std::string& password = "");
    
    // 获取所有设备
    std::vector<DeviceInfo> getAllDevices() const;
    
    // 获取设备详情
    bool getDeviceDetails(DeviceInfo& device);
    
private:
    void discoveryThread();
    void sendProbe();
    bool parseProbeResponse(const std::string& data, DeviceInfo& device);
    bool getDeviceCapabilities(DeviceInfo& device);
    bool getDeviceProfiles(DeviceInfo& device);
    bool getDeviceStreamURI(DeviceInfo& device, DeviceInfo::ProfileInfo& profile);
    
    std::thread discovery_thread_;
    bool discovery_running_ = false;
    int discovery_interval_ = 30;
    
    std::mutex devices_mutex_;
    std::vector<DeviceInfo> devices_;
    
    DeviceCallback on_device_found_;
    DeviceCallback on_device_lost_;
    DeviceCallback on_device_updated_;
    
    int udp_socket_ = -1;
    struct sockaddr_in multicast_addr_;
};