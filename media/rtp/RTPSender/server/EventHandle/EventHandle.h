#ifndef EVENTHANDLE_H
#define EVENTHANDLE_H

#include "types.h"

#include "Device/CameraDevice.h"

class GB28181ServerEventHandle
{
    ///用于输出到界面上的回调函数
public:
    virtual void onReceiveMessage(const char *deviceID, const MessageType &type, const char *msgBody) = 0;  //接收到设备消息
    virtual int  onGetDeviceNodeNum() = 0;
    virtual void onParentInvite(const char *platform_id, const char *target_id) = 0;
    virtual void onParentBye(const char *platform_id, const char *target_id) = 0;
    virtual void setAlarmPriority(std::string sa, std::string ea, std::string am, std::string st, std::string et) = 0;
    virtual bool isDeviceOnline(const char* deviceID) = 0;
    virtual void setSubscribeSNCatlog(std::string sn) = 0;
    virtual std::string getSubscribeSNCatlog() = 0;
};

class VideoChannelEventHandle
{
    ///用于输出到界面上的回调函数
public:
    virtual void onDisPlayVideoData(const uint8_t *rgb32Buffer, const int bufferSize,  const int width, const int height) = 0; //显示视频数据

};

#endif // EVENTHANDLE_H
