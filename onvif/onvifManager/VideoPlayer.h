// VideoPlayer.h
#pragma once

#include "DeviceInfo.h"
#include <atomic>
#include <thread>
#include <mutex>
#include <condition_variable>
#include <QObject>

extern "C" {
#include <libavcodec/avcodec.h>
#include <libavformat/avformat.h>
#include <libavutil/imgutils.h>
#include <libswscale/swscale.h>
#include <libavutil/hwcontext.h>
}

class VideoPlayer : public QObject {
    Q_OBJECT
    
public:
    explicit VideoPlayer(QObject* parent = nullptr);
    ~VideoPlayer();
    
    // 初始化
    bool initialize(const DeviceInfo& device, const std::string& profileToken = "");
    
    // 播放控制
    bool play();
    bool stop();
    bool pause();
    bool resume();
    
    // 录像控制
    bool startRecording(const std::string& filename);
    bool stopRecording();
    bool captureSnapshot(const std::string& filename = "");
    
    // 窗口控制
    void setWindowPosition(int gridX, int gridY, float gridWidth, float gridHeight);
    void showWindow();
    void hideWindow();
    void* getWindowHandle() const;
    
    // 状态查询
    bool isPlaying() const;
    bool isPaused() const;
    bool isRecording() const;
    PlayerStatus getStatus() const;
    
    // 视频信息
    int getVideoWidth() const;
    int getVideoHeight() const;
    float getFrameRate() const;
    int getBitrate() const;
    
    // 音频控制
    void setMute(bool mute);
    void setVolume(int volume);
    bool isMuted() const;
    int getVolume() const;
    
signals:
    void statusChanged(PlayerStatus status);
    void videoSizeChanged(int width, int height);
    void frameRateChanged(float fps);
    void recordingStarted(const std::string& filename);
    void recordingStopped(const std::string& filename, int duration);
    void snapshotSaved(const std::string& filename);
    void errorOccurred(const std::string& error);
    
private:
    // 播放线程
    void playbackThread();
    bool connectStream();
    bool setupDecoders();
    bool setupHardwareAcceleration();
    void cleanup();
    
    // 解码处理
    bool decodeVideoPacket(AVPacket* packet);
    bool decodeAudioPacket(AVPacket* packet);
    void displayVideoFrame(AVFrame* frame);
    void playAudioFrame(AVFrame* frame);
    
    // 录像处理
    bool initRecording();
    bool writeRecordingFrame(AVFrame* frame, AVPacket* packet);
    void closeRecording();
    
    // 工具函数
    std::string getErrorString(int errorCode) const;
    void updateStatus(PlayerStatus newStatus);
    
    DeviceInfo device_;
    std::string profileToken_;
    std::string rtspUrl_;
    
    // FFmpeg相关
    AVFormatContext* formatCtx_ = nullptr;
    AVCodecContext* videoCodecCtx_ = nullptr;
    AVCodecContext* audioCodecCtx_ = nullptr;
    AVCodecContext* recordCodecCtx_ = nullptr;
    AVFormatContext* recordFormatCtx_ = nullptr;
    
    SwsContext* swsCtx_ = nullptr;
    AVBufferRef* hwDeviceCtx_ = nullptr;
    
    int videoStreamIndex_ = -1;
    int audioStreamIndex_ = -1;
    
    // 播放控制
    std::atomic<bool> playing_{false};
    std::atomic<bool> paused_{false};
    std::atomic<bool> recording_{false};
    std::atomic<PlayerStatus> status_{PlayerStatus::Stopped};
    
    std::thread playbackThread_;
    std::mutex playMutex_;
    std::condition_variable playCond_;
    
    // 窗口相关
    void* windowHandle_ = nullptr;
    int windowX_ = 0;
    int windowY_ = 0;
    int windowWidth_ = 0;
    int windowHeight_ = 0;
    
    // 录像相关
    std::string recordFilename_;
    int64_t recordStartTime_ = 0;
    int64_t recordedFrames_ = 0;
    
    // 统计信息
    int videoWidth_ = 0;
    int videoHeight_ = 0;
    float frameRate_ = 0.0f;
    int64_t totalFrames_ = 0;
    int64_t droppedFrames_ = 0;
    
    mutable std::mutex statsMutex_;
};