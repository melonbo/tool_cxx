// PTZController.h
#pragma once

#include "DeviceInfo.h"
#include <QObject>
#include <memory>

// 云台控制方向
enum class PTZDirection {
    Up,
    Down,
    Left,
    Right,
    UpLeft,
    UpRight,
    DownLeft,
    DownRight,
    Stop
};

// 缩放动作
enum class ZoomAction {
    In,
    Out,
    Stop
};

// 预置点操作
enum class PresetAction {
    Goto,
    Set,
    Remove
};

class PTZController : public QObject {
    Q_OBJECT
    
public:
    explicit PTZController(QObject* parent = nullptr);
    ~PTZController();
    
    // 初始化
    bool initialize(const DeviceInfo& device);
    
    // 移动控制
    bool move(PTZDirection direction, float speed = 0.5f);
    bool moveContinuous(float panSpeed, float tiltSpeed, float zoomSpeed = 0.0f);
    bool moveAbsolute(float pan, float tilt, float zoom = 0.0f);
    bool moveRelative(float pan, float tilt, float zoom = 0.0f);
    bool stop();
    
    // 缩放控制
    bool zoom(ZoomAction action, float speed = 0.5f);
    
    // 预置点控制
    bool gotoPreset(const std::string& presetToken);
    bool setPreset(const std::string& presetToken, const std::string& name = "");
    bool removePreset(const std::string& presetToken);
    
    // 获取预置点列表
    std::vector<std::pair<std::string, std::string>> getPresets() const;
    
    // 获取当前位置
    bool getPosition(float& pan, float& tilt, float& zoom) const;
    
    // 获取设备能力
    struct PTZCapabilities {
        bool canPan = false;
        bool canTilt = false;
        bool canZoom = false;
        bool canMoveContinuous = false;
        bool canMoveAbsolute = false;
        bool canMoveRelative = false;
        
        float panMin = -1.0f;
        float panMax = 1.0f;
        float tiltMin = -1.0f;
        float tiltMax = 1.0f;
        float zoomMin = 0.0f;
        float zoomMax = 1.0f;
        
        bool hasPresets = false;
        int maxPresets = 0;
    };
    
    PTZCapabilities getCapabilities() const;
    
signals:
    void moveStarted(PTZDirection direction);
    void moveStopped();
    void presetChanged(const std::string& presetToken, PresetAction action);
    void errorOccurred(const std::string& error);
    
private:
    bool sendPTZRequest(const std::string& action, const std::string& body);
    std::string buildMoveRequest(float panSpeed, float tiltSpeed, float zoomSpeed);
    std::string buildAbsoluteMoveRequest(float pan, float tilt, float zoom);
    std::string buildRelativeMoveRequest(float pan, float tilt, float zoom);
    std::string buildPresetRequest(const std::string& presetToken, PresetAction action);
    
    DeviceInfo device_;
    PTZCapabilities capabilities_;
    
    float currentPan_ = 0.0f;
    float currentTilt_ = 0.0f;
    float currentZoom_ = 0.0f;
    
    std::vector<std::pair<std::string, std::string>> presets_;
    
    bool initialized_ = false;
};