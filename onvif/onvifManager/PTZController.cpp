// PTZController.cpp
#include "PTZController.h"
#include <gsoap/soapH.h>
#include <gsoap/wsseapi.h>
#include <iostream>
#include <sstream>

PTZController::PTZController(QObject* parent) 
    : QObject(parent) {
}

PTZController::~PTZController() {
    // 停止移动
    stop();
}

bool PTZController::initialize(const DeviceInfo& device) {
    device_ = device;
    
    if (device.xaddr.empty()) {
        emit errorOccurred("Device service address is empty");
        return false;
    }
    
    // 检查设备是否支持PTZ
    if (!device.hasPTZ) {
        emit errorOccurred("Device does not support PTZ");
        return false;
    }
    
    // 创建SOAP客户端
    struct soap* soap = soap_new();
    soap_set_namespaces(soap, namespaces);
    
    // 设置认证
    if (!device.username.empty() && !device.password.empty()) {
        soap_wsse_add_UsernameTokenDigest(soap, nullptr, 
                                         device.username.c_str(), 
                                         device.password.c_str());
    }
    
    // 获取PTZ配置
    _tptz__GetConfigurations get_configs;
    _tptz__GetConfigurationsResponse get_configs_response;
    
    std::string ptz_service = device.xaddr;
    if (ptz_service.find("/ptz") == std::string::npos) {
        ptz_service += "/ptz";
    }
    
    if (soap_call___tptz__GetConfigurations(soap, ptz_service.c_str(), 
                                           nullptr, &get_configs, 
                                           &get_configs_response) == SOAP_OK) {
        
        if (!get_configs_response.PTZConfiguration.empty()) {
            auto& config = *get_configs_response.PTZConfiguration[0];
            
            // 解析能力
            if (config.PanTiltLimits) {
                capabilities_.canPan = true;
                capabilities_.canTilt = true;
                
                if (config.PanTiltLimits->Range) {
                    if (config.PanTiltLimits->Range->XRange) {
                        capabilities_.panMin = config.PanTiltLimits->Range->XRange->Min;
                        capabilities_.panMax = config.PanTiltLimits->Range->XRange->Max;
                    }
                    if (config.PanTiltLimits->Range->YRange) {
                        capabilities_.tiltMin = config.PanTiltLimits->Range->YRange->Min;
                        capabilities_.tiltMax = config.PanTiltLimits->Range->YRange->Max;
                    }
                }
            }
            
            if (config.ZoomLimits) {
                capabilities_.canZoom = true;
                
                if (config.ZoomLimits->Range) {
                    capabilities_.zoomMin = config.ZoomLimits->Range->XRange->Min;
                    capabilities_.zoomMax = config.ZoomLimits->Range->XRange->Max;
                }
            }
            
            // 检查移动能力
            capabilities_.canMoveContinuous = true;  // 假设支持连续移动
            capabilities_.canMoveAbsolute = config.MoveStatus != nullptr;
            capabilities_.canMoveRelative = true;
        }
    }
    
    // 获取预置点
    _tptz__GetPresets get_presets;
    _tptz__GetPresetsResponse get_presets_response;
    
    get_presets.ProfileToken = "Profile_1";  // 使用第一个profile
    
    if (soap_call___tptz__GetPresets(soap, ptz_service.c_str(), 
                                    nullptr, &get_presets, 
                                    &get_presets_response) == SOAP_OK) {
        
        capabilities_.hasPresets = true;
        
        for (auto& preset : get_presets_response.Preset) {
            presets_.emplace_back(preset->token, preset->Name ? *preset->Name : "");
        }
    }
    
    // 清理
    soap_destroy(soap);
    soap_end(soap);
    soap_free(soap);
    
    initialized_ = true;
    return true;
}

bool PTZController::move(PTZDirection direction, float speed) {
    if (!initialized_) {
        emit errorOccurred("PTZ controller not initialized");
        return false;
    }
    
    float panSpeed = 0.0f;
    float tiltSpeed = 0.0f;
    
    switch (direction) {
        case PTZDirection::Up:
            tiltSpeed = speed;
            break;
        case PTZDirection::Down:
            tiltSpeed = -speed;
            break;
        case PTZDirection::Left:
            panSpeed = -speed;
            break;
        case PTZDirection::Right:
            panSpeed = speed;
            break;
        case PTZDirection::UpLeft:
            panSpeed = -speed;
            tiltSpeed = speed;
            break;
        case PTZDirection::UpRight:
            panSpeed = speed;
            tiltSpeed = speed;
            break;
        case PTZDirection::DownLeft:
            panSpeed = -speed;
            tiltSpeed = -speed;
            break;
        case PTZDirection::DownRight:
            panSpeed = speed;
            tiltSpeed = -speed;
            break;
        case PTZDirection::Stop:
            panSpeed = 0.0f;
            tiltSpeed = 0.0f;
            break;
    }
    
    bool result = moveContinuous(panSpeed, tiltSpeed, 0.0f);
    
    if (result && direction != PTZDirection::Stop) {
        emit moveStarted(direction);
    } else if (direction == PTZDirection::Stop) {
        emit moveStopped();
    }
    
    return result;
}

bool PTZController::moveContinuous(float panSpeed, float tiltSpeed, float zoomSpeed) {
    std::string request = buildMoveRequest(panSpeed, tiltSpeed, zoomSpeed);
    return sendPTZRequest("ContinuousMove", request);
}

bool PTZController::stop() {
    struct soap* soap = soap_new();
    soap_set_namespaces(soap, namespaces);
    
    // 设置认证
    if (!device_.username.empty() && !device_.password.empty()) {
        soap_wsse_add_UsernameTokenDigest(soap, nullptr, 
                                         device_.username.c_str(), 
                                         device_.password.c_str());
    }
    
    std::string ptz_service = device_.xaddr;
    if (ptz_service.find("/ptz") == std::string::npos) {
        ptz_service += "/ptz";
    }
    
    _tptz__Stop stop;
    _tptz__StopResponse stop_response;
    
    stop.ProfileToken = "Profile_1";
    stop.PanTilt = true;
    stop.Zoom = true;
    
    bool result = (soap_call___tptz__Stop(soap, ptz_service.c_str(), 
                                         nullptr, &stop, &stop_response) == SOAP_OK);
    
    // 清理
    soap_destroy(soap);
    soap_end(soap);
    soap_free(soap);
    
    if (result) {
        emit moveStopped();
    }
    
    return result;
}

bool PTZController::gotoPreset(const std::string& presetToken) {
    std::string request = buildPresetRequest(presetToken, PresetAction::Goto);
    bool result = sendPTZRequest("GotoPreset", request);
    
    if (result) {
        emit presetChanged(presetToken, PresetAction::Goto);
    }
    
    return result;
}

std::string PTZController::buildMoveRequest(float panSpeed, float tiltSpeed, float zoomSpeed) {
    std::stringstream ss;
    
    ss << R"(<tptz:ContinuousMove xmlns:tptz="http://www.onvif.org/ver20/ptz/wsdl">)";
    ss << R"(<tptz:ProfileToken>Profile_1</tptz:ProfileToken>)";
    
    ss << R"(<tptz:Velocity>)";
    ss << R"(<tt:PanTilt x=")" << panSpeed << R"(" y=")" << tiltSpeed << R"("/>)";
    if (zoomSpeed != 0.0f && capabilities_.canZoom) {
        ss << R"(<tt:Zoom x=")" << zoomSpeed << R"("/>)";
    }
    ss << R"(</tptz:Velocity>)";
    
    ss << R"(</tptz:ContinuousMove>)";
    
    return ss.str();
}

std::string PTZController::buildPresetRequest(const std::string& presetToken, PresetAction action) {
    std::stringstream ss;
    
    switch (action) {
        case PresetAction::Goto:
            ss << R"(<tptz:GotoPreset xmlns:tptz="http://www.onvif.org/ver20/ptz/wsdl">)";
            ss << R"(<tptz:ProfileToken>Profile_1</tptz:ProfileToken>)";
            ss << R"(<tptz:PresetToken>)" << presetToken << R"(</tptz:PresetToken>)";
            ss << R"(</tptz:GotoPreset>)";
            break;
            
        case PresetAction::Set:
            ss << R"(<tptz:SetPreset xmlns:tptz="http://www.onvif.org/ver20/ptz/wsdl">)";
            ss << R"(<tptz:ProfileToken>Profile_1</tptz:ProfileToken>)";
            ss << R"(<tptz:PresetToken>)" << presetToken << R"(</tptz:PresetToken>)";
            ss << R"(</tptz:SetPreset>)";
            break;
            
        case PresetAction::Remove:
            ss << R"(<tptz:RemovePreset xmlns:tptz="http://www.onvif.org/ver20/ptz/wsdl">)";
            ss << R"(<tptz:ProfileToken>Profile_1</tptz:ProfileToken>)";
            ss << R"(<tptz:PresetToken>)" << presetToken << R"(</tptz:PresetToken>)";
            ss << R"(</tptz:RemovePreset>)";
            break;
    }
    
    return ss.str();
}