// ConfigManager.h
#pragma once

#include <QObject>
#include <QSettings>
#include <QJsonObject>
#include <QJsonDocument>

class ConfigManager : public QObject {
    Q_OBJECT
    
public:
    explicit ConfigManager(QObject* parent = nullptr);
    ~ConfigManager();
    
    // 单例模式
    static ConfigManager* instance();
    
    // 加载/保存配置
    bool loadConfig();
    bool saveConfig();
    
    // 通用配置访问
    QVariant getValue(const QString& key, const QVariant& defaultValue = QVariant());
    void setValue(const QString& key, const QVariant& value);
    
    // 设备配置
    bool saveDeviceConfig(const QString& deviceId, const QJsonObject& config);
    QJsonObject loadDeviceConfig(const QString& deviceId);
    bool deleteDeviceConfig(const QString& deviceId);
    
    // 窗口配置
    void saveWindowState(const QByteArray& state);
    QByteArray loadWindowState() const;
    
    void saveWindowGeometry(const QByteArray& geometry);
    QByteArray loadWindowGeometry() const;
    
    // 录像配置
    struct RecordConfig {
        QString path = "./records";
        int maxDays = 30;
        bool autoDelete = true;
        int diskThreshold = 90;  // 磁盘使用率阈值%
        QString format = "mp4";
        int segmentDuration = 3600;  // 分段时长(秒)
    };
    
    RecordConfig getRecordConfig() const;
    void setRecordConfig(const RecordConfig& config);
    
    // 网络配置
    struct NetworkConfig {
        int discoveryTimeout = 5;
        int discoveryPort = 3702;
        QString discoveryMulticastIp = "239.255.255.250";
        QString rtspTransport = "tcp";
        int rtspTimeout = 10;
        int bufferSize = 1024 * 1024;  // 1MB
    };
    
    NetworkConfig getNetworkConfig() const;
    void setNetworkConfig(const NetworkConfig& config);
    
    // 视频配置
    struct VideoConfig {
        int defaultLayout = 4;
        int maxChannels = 16;
        bool hardwareAcceleration = true;
        QString hwaccelType = "auto";
        int decodeThreads = 4;
        int cacheSize = 30;
        bool enableAudio = true;
        int defaultVolume = 80;
    };
    
    VideoConfig getVideoConfig() const;
    void setVideoConfig(const VideoConfig& config);
    
    // UI配置
    struct UIConfig {
        QString theme = "dark";
        int fontSize = 12;
        bool showGrid = true;
        bool autoHideToolbar = false;
        bool rememberWindowState = true;
        QString language = "zh_CN";
    };
    
    UIConfig getUIConfig() const;
    void setUIConfig(const UIConfig& config);
    
signals:
    void configChanged(const QString& section, const QString& key);
    void recordConfigChanged(const RecordConfig& config);
    void networkConfigChanged(const NetworkConfig& config);
    void videoConfigChanged(const VideoConfig& config);
    void uiConfigChanged(const UIConfig& config);
    
private:
    QString getConfigFilePath() const;
    QString getDeviceConfigPath(const QString& deviceId) const;
    
    QSettings* settings_ = nullptr;
    
    RecordConfig recordConfig_;
    NetworkConfig networkConfig_;
    VideoConfig videoConfig_;
    UIConfig uiConfig_;
    
    static ConfigManager* instance_;
};