// ConfigManager.cpp
#include "ConfigManager.h"
#include <QDir>
#include <QFile>
#include <QStandardPaths>
#include <QDebug>

ConfigManager* ConfigManager::instance_ = nullptr;

ConfigManager::ConfigManager(QObject* parent) 
    : QObject(parent) {
    
    // 确保配置目录存在
    QString configDir = QStandardPaths::writableLocation(QStandardPaths::AppConfigLocation);
    if (!QDir().exists(configDir)) {
        QDir().mkpath(configDir);
    }
    
    QString configFile = configDir + "/onvif_client.ini";
    settings_ = new QSettings(configFile, QSettings::IniFormat, this);
    
    // 加载配置
    loadConfig();
}

ConfigManager::~ConfigManager() {
    saveConfig();
}

ConfigManager* ConfigManager::instance() {
    if (!instance_) {
        instance_ = new ConfigManager();
    }
    return instance_;
}

bool ConfigManager::loadConfig() {
    if (!settings_) {
        return false;
    }
    
    // 加载录像配置
    settings_->beginGroup("Record");
    recordConfig_.path = settings_->value("path", "./records").toString();
    recordConfig_.maxDays = settings_->value("maxDays", 30).toInt();
    recordConfig_.autoDelete = settings_->value("autoDelete", true).toBool();
    recordConfig_.diskThreshold = settings_->value("diskThreshold", 90).toInt();
    recordConfig_.format = settings_->value("format", "mp4").toString();
    recordConfig_.segmentDuration = settings_->value("segmentDuration", 3600).toInt();
    settings_->endGroup();
    
    // 加载网络配置
    settings_->beginGroup("Network");
    networkConfig_.discoveryTimeout = settings_->value("discoveryTimeout", 5).toInt();
    networkConfig_.discoveryPort = settings_->value("discoveryPort", 3702).toInt();
    networkConfig_.discoveryMulticastIp = settings_->value("discoveryMulticastIp", 
                                                          "239.255.255.250").toString();
    networkConfig_.rtspTransport = settings_->value("rtspTransport", "tcp").toString();
    networkConfig_.rtspTimeout = settings_->value("rtspTimeout", 10).toInt();
    networkConfig_.bufferSize = settings_->value("bufferSize", 1024 * 1024).toInt();
    settings_->endGroup();
    
    // 加载视频配置
    settings_->beginGroup("Video");
    videoConfig_.defaultLayout = settings_->value("defaultLayout", 4).toInt();
    videoConfig_.maxChannels = settings_->value("maxChannels", 16).toInt();
    videoConfig_.hardwareAcceleration = settings_->value("hardwareAcceleration", true).toBool();
    videoConfig_.hwaccelType = settings_->value("hwaccelType", "auto").toString();
    videoConfig_.decodeThreads = settings_->value("decodeThreads", 4).toInt();
    videoConfig_.cacheSize = settings_->value("cacheSize", 30).toInt();
    videoConfig_.enableAudio = settings_->value("enableAudio", true).toBool();
    videoConfig_.defaultVolume = settings_->value("defaultVolume", 80).toInt();
    settings_->endGroup();
    
    // 加载UI配置
    settings_->beginGroup("UI");
    uiConfig_.theme = settings_->value("theme", "dark").toString();
    uiConfig_.fontSize = settings_->value("fontSize", 12).toInt();
    uiConfig_.showGrid = settings_->value("showGrid", true).toBool();
    uiConfig_.autoHideToolbar = settings_->value("autoHideToolbar", false).toBool();
    uiConfig_.rememberWindowState = settings_->value("rememberWindowState", true).toBool();
    uiConfig_.language = settings_->value("language", "zh_CN").toString();
    settings_->endGroup();
    
    return true;
}

bool ConfigManager::saveConfig() {
    if (!settings_) {
        return false;
    }
    
    // 保存录像配置
    settings_->beginGroup("Record");
    settings_->setValue("path", recordConfig_.path);
    settings_->setValue("maxDays", recordConfig_.maxDays);
    settings_->setValue("autoDelete", recordConfig_.autoDelete);
    settings_->setValue("diskThreshold", recordConfig_.diskThreshold);
    settings_->setValue("format", recordConfig_.format);
    settings_->setValue("segmentDuration", recordConfig_.segmentDuration);
    settings_->endGroup();
    
    // 保存网络配置
    settings_->beginGroup("Network");
    settings_->setValue("discoveryTimeout", networkConfig_.discoveryTimeout);
    settings_->setValue("discoveryPort", networkConfig_.discoveryPort);
    settings_->setValue("discoveryMulticastIp", networkConfig_.discoveryMulticastIp);
    settings_->setValue("rtspTransport", networkConfig_.rtspTransport);
    settings_->setValue("rtspTimeout", networkConfig_.rtspTimeout);
    settings_->setValue("bufferSize", networkConfig_.bufferSize);
    settings_->endGroup();
    
    // 保存视频配置
    settings_->beginGroup("Video");
    settings_->setValue("defaultLayout", videoConfig_.defaultLayout);
    settings_->setValue("maxChannels", videoConfig_.maxChannels);
    settings_->setValue("hardwareAcceleration", videoConfig_.hardwareAcceleration);
    settings_->setValue("hwaccelType", videoConfig_.hwaccelType);
    settings_->setValue("decodeThreads", videoConfig_.decodeThreads);
    settings_->setValue("cacheSize", videoConfig_.cacheSize);
    settings_->setValue("enableAudio", videoConfig_.enableAudio);
    settings_->setValue("defaultVolume", videoConfig_.defaultVolume);
    settings_->endGroup();
    
    // 保存UI配置
    settings_->beginGroup("UI");
    settings_->setValue("theme", uiConfig_.theme);
    settings_->setValue("fontSize", uiConfig_.fontSize);
    settings_->setValue("showGrid", uiConfig_.showGrid);
    settings_->setValue("autoHideToolbar", uiConfig_.autoHideToolbar);
    settings_->setValue("rememberWindowState", uiConfig_.rememberWindowState);
    settings_->setValue("language", uiConfig_.language);
    settings_->endGroup();
    
    settings_->sync();
    
    return true;
}

bool ConfigManager::saveDeviceConfig(const QString& deviceId, const QJsonObject& config) {
    QString configPath = getDeviceConfigPath(deviceId);
    
    QFile file(configPath);
    if (!file.open(QIODevice::WriteOnly)) {
        qWarning() << "Failed to open device config file:" << configPath;
        return false;
    }
    
    QJsonDocument doc(config);
    file.write(doc.toJson());
    file.close();
    
    return true;
}

QJsonObject ConfigManager::loadDeviceConfig(const QString& deviceId) {
    QString configPath = getDeviceConfigPath(deviceId);
    
    QFile file(configPath);
    if (!file.open(QIODevice::ReadOnly)) {
        return QJsonObject();
    }
    
    QByteArray data = file.readAll();
    file.close();
    
    QJsonDocument doc = QJsonDocument::fromJson(data);
    return doc.object();
}

QString ConfigManager::getDeviceConfigPath(const QString& deviceId) const {
    QString configDir = QStandardPaths::writableLocation(QStandardPaths::AppConfigLocation);
    QString deviceDir = configDir + "/devices";
    
    if (!QDir().exists(deviceDir)) {
        QDir().mkpath(deviceDir);
    }
    
    // 使用设备ID作为文件名
    return deviceDir + "/" + deviceId + ".json";
}