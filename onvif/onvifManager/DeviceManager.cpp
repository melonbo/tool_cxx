// DeviceManager.cpp
#include "DeviceManager.h"
#include <QSqlQuery>
#include <QSqlError>
#include <QDir>
#include <QCryptographicHash>

DeviceManager::DeviceManager(QObject* parent) 
    : QObject(parent) 
    , discoverer_(std::make_unique<ONVIFDiscoverer>()) {
    
    // 连接信号
    discoverer_->setOnDeviceFound([this](const DeviceInfo& device) {
        onDeviceFound(device);
    });
    
    discoverer_->setOnDeviceLost([this](const DeviceInfo& device) {
        onDeviceLost(device);
    });
    
    discoverer_->setOnDeviceUpdated([this](const DeviceInfo& device) {
        onDeviceUpdated(device);
    });
}

DeviceManager::~DeviceManager() {
    if (db_.isOpen()) {
        db_.close();
    }
}

bool DeviceManager::initialize() {
    if (!initDatabase()) {
        return false;
    }
    
    if (!loadAllDevicesFromDatabase()) {
        return false;
    }
    
    return true;
}

bool DeviceManager::initDatabase() {
    // 创建数据库连接
    db_ = QSqlDatabase::addDatabase("QSQLITE", "onvif_client");
    
    // 获取应用数据目录
    QString dataDir = QDir::homePath() + "/.onvif-client";
    if (!QDir().exists(dataDir)) {
        QDir().mkpath(dataDir);
    }
    
    QString dbPath = dataDir + "/devices.db";
    db_.setDatabaseName(dbPath);
    
    if (!db_.open()) {
        qCritical() << "Failed to open database:" << db_.lastError().text();
        return false;
    }
    
    // 创建表
    QSqlQuery query(db_);
    
    // 设备表
    query.exec(R"(
        CREATE TABLE IF NOT EXISTS devices (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            ip TEXT NOT NULL,
            port INTEGER DEFAULT 80,
            username TEXT,
            password TEXT,
            manufacturer TEXT,
            model TEXT,
            firmware TEXT,
            xaddr TEXT,
            has_ptz INTEGER DEFAULT 0,
            has_audio INTEGER DEFAULT 0,
            has_events INTEGER DEFAULT 0,
            online INTEGER DEFAULT 0,
            last_seen DATETIME,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    )");
    
    // 设备配置表
    query.exec(R"(
        CREATE TABLE IF NOT EXISTS device_profiles (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id TEXT NOT NULL,
            token TEXT NOT NULL,
            name TEXT,
            width INTEGER,
            height INTEGER,
            fps REAL,
            bitrate INTEGER,
            encoding TEXT,
            is_main INTEGER DEFAULT 0,
            rtsp_url TEXT,
            FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE CASCADE
        )
    )");
    
    // 设备分组表
    query.exec(R"(
        CREATE TABLE IF NOT EXISTS device_groups (
            device_id TEXT NOT NULL,
            group_name TEXT NOT NULL,
            PRIMARY KEY (device_id, group_name),
            FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE CASCADE
        )
    )");
    
    return true;
}

bool DeviceManager::addDevice(const DeviceInfo& device) {
    std::lock_guard<std::mutex> lock(mutex_);
    
    std::string deviceId = generateDeviceId(device);
    
    // 检查设备是否已存在
    if (devices_.find(deviceId) != devices_.end()) {
        qWarning() << "Device already exists:" << QString::fromStdString(deviceId);
        return false;
    }
    
    // 保存到数据库
    if (!saveDeviceToDatabase(device)) {
        return false;
    }
    
    // 添加到内存
    devices_[deviceId] = device;
    
    // 发出信号
    emit deviceAdded(device);
    
    return true;
}

bool DeviceManager::saveDeviceToDatabase(const DeviceInfo& device) {
    std::string deviceId = generateDeviceId(device);
    
    QSqlQuery query(db_);
    query.prepare(R"(
        INSERT OR REPLACE INTO devices 
        (id, name, ip, port, username, password, manufacturer, model, firmware, 
         xaddr, has_ptz, has_audio, has_events, online, last_seen)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    )");
    
    query.addBindValue(QString::fromStdString(deviceId));
    query.addBindValue(QString::fromStdString(device.name));
    query.addBindValue(QString::fromStdString(device.ip));
    query.addBindValue(device.port);
    query.addBindValue(QString::fromStdString(device.username));
    
    // 加密密码
    QString encryptedPassword = QString::fromStdString(device.password);
    if (!encryptedPassword.isEmpty()) {
        encryptedPassword = QString(QCryptographicHash::hash(
            encryptedPassword.toUtf8(), QCryptographicHash::Sha256).toHex());
    }
    query.addBindValue(encryptedPassword);
    
    query.addBindValue(QString::fromStdString(device.manufacturer));
    query.addBindValue(QString::fromStdString(device.model));
    query.addBindValue(QString::fromStdString(device.firmware));
    query.addBindValue(QString::fromStdString(device.xaddr));
    query.addBindValue(device.hasPTZ ? 1 : 0);
    query.addBindValue(device.hasAudio ? 1 : 0);
    query.addBindValue(device.hasEvents ? 1 : 0);
    query.addBindValue(device.online ? 1 : 0);
    query.addBindValue(QDateTime::currentDateTime());
    
    if (!query.exec()) {
        qCritical() << "Failed to save device to database:" << query.lastError().text();
        return false;
    }
    
    // 保存Profile信息
    for (const auto& profile : device.profiles) {
        QSqlQuery profileQuery(db_);
        profileQuery.prepare(R"(
            INSERT OR REPLACE INTO device_profiles
            (device_id, token, name, width, height, fps, bitrate, encoding, is_main, rtsp_url)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        )");
        
        profileQuery.addBindValue(QString::fromStdString(deviceId));
        profileQuery.addBindValue(QString::fromStdString(profile.token));
        profileQuery.addBindValue(QString::fromStdString(profile.name));
        profileQuery.addBindValue(profile.width);
        profileQuery.addBindValue(profile.height);
        profileQuery.addBindValue(profile.fps);
        profileQuery.addBindValue(profile.bitrate);
        profileQuery.addBindValue(QString::fromStdString(profile.encoding));
        profileQuery.addBindValue(profile.token.find("1") != std::string::npos ? 1 : 0);
        profileQuery.addBindValue(QString::fromStdString(profile.rtspUrl));
        
        if (!profileQuery.exec()) {
            qWarning() << "Failed to save profile:" << profileQuery.lastError().text();
        }
    }
    
    return true;
}

void DeviceManager::onDeviceFound(const DeviceInfo& device) {
    std::string deviceId = generateDeviceId(device);
    
    std::lock_guard<std::mutex> lock(mutex_);
    
    if (devices_.find(deviceId) == devices_.end()) {
        // 新设备
        devices_[deviceId] = device;
        saveDeviceToDatabase(device);
        emit deviceAdded(device);
    } else {
        // 更新现有设备
        DeviceInfo& existing = devices_[deviceId];
        bool wasOnline = existing.online;
        existing = device;
        existing.online = true;
        
        saveDeviceToDatabase(existing);
        
        if (!wasOnline) {
            emit deviceStatusChanged(deviceId, true);
        }
        emit deviceUpdated(existing);
    }
}

void DeviceManager::startAutoDiscovery(bool enable, int interval) {
    if (enable) {
        discoverer_->startContinuousDiscovery(interval);
        emit discoveryStarted();
    } else {
        discoverer_->stopContinuousDiscovery();
        emit discoveryStopped();
    }
    
    auto_discovery_ = enable;
    discovery_interval_ = interval;
}