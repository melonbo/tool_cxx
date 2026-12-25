// VideoManager.cpp
#include "VideoManager.h"
#include "VideoPlayer.h"
#include <algorithm>
#include <chrono>
#include <sstream>
#include <iomanip>

VideoManager::VideoManager(QObject* parent) 
    : QObject(parent) {
}

VideoManager::~VideoManager() {
    stopAll();
}

bool VideoManager::play(const std::string& deviceId, const std::string& profileToken) {
    std::lock_guard<std::mutex> lock(mutex_);
    
    // 检查是否达到最大通道数
    if (activeChannels_ >= maxChannels_) {
        qWarning() << "Maximum channels reached:" << maxChannels_;
        return false;
    }
    
    std::string playerId = generatePlayerId(deviceId, profileToken);
    
    // 检查是否已经在播放
    auto it = players_.find(playerId);
    if (it != players_.end() && it->second->isPlaying()) {
        qInfo() << "Player already playing:" << QString::fromStdString(playerId);
        return true;
    }
    
    // 创建播放器
    auto player = std::make_unique<VideoPlayer>();
    
    // TODO: 获取设备信息
    DeviceInfo device;
    // device = deviceManager->getDevice(deviceId);
    
    std::string rtspUrl = ""; // 从设备信息获取RTSP URL
    
    if (!player->initialize(device, profileToken)) {
        qCritical() << "Failed to initialize player for device:" 
                   << QString::fromStdString(deviceId);
        return false;
    }
    
    // 连接信号
    connect(player.get(), &VideoPlayer::statusChanged, 
            [this, deviceId](PlayerStatus status) {
        auto infoIt = playerInfos_.find(deviceId);
        if (infoIt != playerInfos_.end()) {
            infoIt->second.status = status;
            
            if (status == PlayerStatus::Playing) {
                emit playerStarted(deviceId);
            } else if (status == PlayerStatus::Stopped) {
                emit playerStopped(deviceId);
            } else if (status == PlayerStatus::Error) {
                // 从VideoPlayer获取错误信息
                emit playerError(deviceId, "Playback error");
            }
        }
    });
    
    // 开始播放
    if (!player->play()) {
        qCritical() << "Failed to start playback for device:" 
                   << QString::fromStdString(deviceId);
        return false;
    }
    
    // 保存播放器
    players_[playerId] = std::move(player);
    
    // 更新播放器信息
    VideoPlayerInfo info;
    info.playerId = playerId;
    info.deviceId = deviceId;
    info.profileToken = profileToken;
    info.status = PlayerStatus::Playing;
    info.startTime = std::time(nullptr);
    
    // 从播放器获取视频信息
    auto* playerPtr = players_[playerId].get();
    info.width = playerPtr->getVideoWidth();
    info.height = playerPtr->getVideoHeight();
    info.fps = playerPtr->getFrameRate();
    
    playerInfos_[deviceId] = info;
    activeChannels_++;
    
    // 更新布局
    updateLayout();
    
    return true;
}

bool VideoManager::stop(const std::string& deviceId) {
    std::lock_guard<std::mutex> lock(mutex_);
    
    // 查找播放器
    auto it = std::find_if(players_.begin(), players_.end(),
        [&deviceId](const auto& pair) {
            return pair.first.find(deviceId) != std::string::npos;
        });
    
    if (it == players_.end()) {
        qWarning() << "Player not found for device:" << QString::fromStdString(deviceId);
        return false;
    }
    
    // 停止播放
    it->second->stop();
    
    // 从信息表中移除
    auto infoIt = playerInfos_.find(deviceId);
    if (infoIt != playerInfos_.end()) {
        playerInfos_.erase(infoIt);
    }
    
    // 删除播放器
    players_.erase(it);
    activeChannels_--;
    
    // 更新布局
    updateLayout();
    
    emit playerStopped(deviceId);
    
    return true;
}

bool VideoManager::startRecording(const std::string& deviceId, const std::string& filename) {
    std::lock_guard<std::mutex> lock(mutex_);
    
    // 查找播放器
    auto it = std::find_if(players_.begin(), players_.end(),
        [&deviceId](const auto& pair) {
            return pair.first.find(deviceId) != std::string::npos;
        });
    
    if (it == players_.end()) {
        qWarning() << "Player not found for device:" << QString::fromStdString(deviceId);
        return false;
    }
    
    // 生成文件名
    std::string recordFile = filename;
    if (recordFile.empty()) {
        auto now = std::chrono::system_clock::now();
        auto time = std::chrono::system_clock::to_time_t(now);
        std::tm tm = *std::localtime(&time);
        
        std::stringstream ss;
        ss << "record_" << deviceId << "_" 
           << std::put_time(&tm, "%Y%m%d_%H%M%S") << ".mp4";
        recordFile = ss.str();
    }
    
    // 开始录像
    if (!it->second->startRecording(recordFile)) {
        qCritical() << "Failed to start recording for device:" 
                   << QString::fromStdString(deviceId);
        return false;
    }
    
    // 更新信息
    auto infoIt = playerInfos_.find(deviceId);
    if (infoIt != playerInfos_.end()) {
        infoIt->second.isRecording = true;
        infoIt->second.recordingFile = recordFile;
    }
    
    emit recordingStarted(deviceId, recordFile);
    
    return true;
}

void VideoManager::setLayout(LayoutType layout) {
    if (layout == currentLayout_) {
        return;
    }
    
    currentLayout_ = layout;
    updateLayout();
    
    emit layoutChanged(layout);
}

void VideoManager::updateLayout() {
    int maxInLayout = static_cast<int>(currentLayout_);
    if (currentLayout_ == LayoutType::Auto) {
        maxInLayout = activeChannels_;
    }
    
    // 计算每个窗口的位置和大小
    int cols = static_cast<int>(std::sqrt(maxInLayout));
    int rows = (maxInLayout + cols - 1) / cols;
    
    int windowIndex = 0;
    for (auto& pair : players_) {
        if (windowIndex >= maxInLayout) {
            // 超出布局的窗口隐藏
            pair.second->hideWindow();
        } else {
            // 计算窗口位置
            int row = windowIndex / cols;
            int col = windowIndex % cols;
            
            // 设置窗口位置和大小
            // 这里需要根据实际的UI布局来计算
            pair.second->setWindowPosition(col, row, 1.0f / cols, 1.0f / rows);
            windowIndex++;
        }
    }
}