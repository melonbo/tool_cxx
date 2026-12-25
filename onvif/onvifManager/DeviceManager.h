// DeviceManager.h
#pragma once

#include "ONVIFDiscoverer.h"
#include <map>
#include <memory>
#include <QObject>
#include <QSqlDatabase>

class DeviceManager : public QObject {
    Q_OBJECT
    
public:
    explicit DeviceManager(QObject* parent = nullptr);
    ~DeviceManager();
    
    // 初始化
    bool initialize();
    
    // 设备操作
    bool addDevice(const DeviceInfo& device);
    bool removeDevice(const std::string& deviceId);
    bool updateDevice(const DeviceInfo& device);
    
    // 获取设备
    DeviceInfo getDevice(const std::string& deviceId) const;
    std::vector<DeviceInfo> getAllDevices() const;
    std::vector<DeviceInfo> getOnlineDevices() const;
    
    // 设备分组
    bool addDeviceToGroup(const std::string& deviceId, const std::string& groupName);
    bool removeDeviceFromGroup(const std::string& deviceId, const std::string& groupName);
    std::vector<std::string> getDeviceGroups(const std::string& deviceId) const;
    std::vector<DeviceInfo> getDevicesInGroup(const std::string& groupName) const;
    
    // 自动发现
    void startAutoDiscovery(bool enable, int interval = 30);
    
signals:
    void deviceAdded(const DeviceInfo& device);
    void deviceRemoved(const std::string& deviceId);
    void deviceUpdated(const DeviceInfo& device);
    void deviceStatusChanged(const std::string& deviceId, bool online);
    void discoveryStarted();
    void discoveryStopped();
    
public slots:
    void scanNetwork();
    void refreshDeviceStatus();
    
private slots:
    void onDeviceFound(const DeviceInfo& device);
    void onDeviceLost(const DeviceInfo& device);
    void onDeviceUpdated(const DeviceInfo& device);
    
private:
    bool initDatabase();
    bool saveDeviceToDatabase(const DeviceInfo& device);
    bool loadDeviceFromDatabase(const std::string& deviceId, DeviceInfo& device);
    bool loadAllDevicesFromDatabase();
    bool deleteDeviceFromDatabase(const std::string& deviceId);
    
    std::string generateDeviceId(const DeviceInfo& device) const;
    
    std::unique_ptr<ONVIFDiscoverer> discoverer_;
    std::map<std::string, DeviceInfo> devices_;
    std::map<std::string, std::vector<std::string>> device_groups_;
    
    QSqlDatabase db_;
    bool auto_discovery_ = false;
    int discovery_interval_ = 30;
    
    mutable std::mutex mutex_;
};