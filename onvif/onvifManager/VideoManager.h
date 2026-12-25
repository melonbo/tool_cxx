// VideoManager.h
#pragma once

#include "DeviceManager.h"
#include <map>
#include <memory>
#include <vector>
#include <QObject>

// 布局类型
enum class LayoutType {
    Single = 1,
    Four = 4,
    Nine = 9,
    Sixteen = 16,
    Auto = 0
};

// 播放器状态
enum class PlayerStatus {
    Stopped,
    Connecting,
    Playing,
    Paused,
    Error
};

struct VideoPlayerInfo {
    std::string playerId;
    std::string deviceId;
    std::string profileToken;
    PlayerStatus status = PlayerStatus::Stopped;
    int width = 0;
    int height = 0;
    float fps = 0.0f;
    bool isRecording = false;
    std::string recordingFile;
    time_t startTime = 0;
};

class VideoPlayer;
class VideoManager : public QObject {
    Q_OBJECT
    
public:
    explicit VideoManager(QObject* parent = nullptr);
    ~VideoManager();
    
    // 播放控制
    bool play(const std::string& deviceId, const std::string& profileToken = "");
    bool stop(const std::string& deviceId);
    bool stopAll();
    
    bool pause(const std::string& deviceId);
    bool resume(const std::string& deviceId);
    
    // 录像控制
    bool startRecording(const std::string& deviceId, const std::string& filename = "");
    bool stopRecording(const std::string& deviceId);
    bool captureSnapshot(const std::string& deviceId, const std::string& filename = "");
    
    // 布局管理
    void setLayout(LayoutType layout);
    LayoutType getLayout() const;
    
    // 获取播放器信息
    VideoPlayerInfo getPlayerInfo(const std::string& deviceId) const;
    std::vector<VideoPlayerInfo> getAllPlayerInfo() const;
    
    // 获取视频窗口句柄
    void* getVideoWindow(const std::string& deviceId) const;
    
    // 设置最大播放通道数
    void setMaxChannels(int max);
    int getMaxChannels() const;
    
    // 音频控制
    void setMute(const std::string& deviceId, bool mute);
    void setVolume(const std::string& deviceId, int volume);
    
signals:
    void playerStarted(const std::string& deviceId);
    void playerStopped(const std::string& deviceId);
    void playerError(const std::string& deviceId, const std::string& error);
    void recordingStarted(const std::string& deviceId, const std::string& filename);
    void recordingStopped(const std::string& deviceId, const std::string& filename);
    void snapshotCaptured(const std::string& deviceId, const std::string& filename);
    void layoutChanged(LayoutType layout);
    
private slots:
    void onDeviceRemoved(const std::string& deviceId);
    
private:
    std::string generatePlayerId(const std::string& deviceId, const std::string& profileToken) const;
    void updateLayout();
    
    std::map<std::string, std::unique_ptr<VideoPlayer>> players_;
    std::map<std::string, VideoPlayerInfo> playerInfos_;
    
    LayoutType currentLayout_ = LayoutType::Four;
    int maxChannels_ = 16;
    int activeChannels_ = 0;
    
    mutable std::mutex mutex_;
};