#ifndef GB28181SERVER_H
#define GB28181SERVER_H
#include "common.h"
#include <stdio.h>
#include <string>
#include <list>
#include <vector>
#include <map>
#include <thread>
#include <mutex>
extern "C"{
#include "eXosip2/eXosip.h"
}

#include "types.h"
#include "Device/CameraDevice.h"
#include "RtpReceiver/RtpReceiver.h"

class GB28181ServerEventHandle;

struct st_call_info{
    std::string platform_id;
    std::string target_id;
    int cid;
    int did;
};

class GB28181Server
{
public:
    GB28181Server();

    /**
     * @brief setEventHandle 设置回调函数
     * @param handle
     */
    void setEventHandle(const GB28181ServerEventHandle *handle){mGB28181ServerEventHandle = (GB28181ServerEventHandle *)handle;
                                                                mRtpReceiver->setEventHandle(handle);}

    /**
     * @brief setLocalIp 设置本地IP（此IP用于与相机交互时，写在source里面的IP）
     * @param ip
     * @param port
     */
    void setLocalIp(const char *ip, const int &port);

    /**
     * @brief setGBServerInfo 设置GB服务器信息
     * @param sipId    [in] ip地址
     * @param passwd   [in] 密码
     * @param realm    [in] 域
     */
    void setGBServerInfo(const char *sipId, const char *passwd, const char *realm);

    void start();
    void stop();
    void stopRtpReceiver(int id);
    void doSendCatalog(const CameraDevice &device);
    void doSendDeviceInfo(const CameraDevice &device);
    void doSendDeviceStatus(const CameraDevice &device);
    void doSendRecordInfo(const CameraDevice &device);
    void doSendDeviceConfigBasic(const CameraDevice &device);
    void doSendDeviceConfigVideo(const CameraDevice &device);
    void doSendInvitePlay(const char* platform_id, const VideoChannel *channelNode);
    void doSendInvitePlay(const char* platform_id, const CameraDevice &device);
    void doSendFinishPlay(const VideoChannel *channelNode);

    void doSendBye(CameraDevice &device);
    void doSendBye(const char *platform_id, const char *target_id);
    bool isCameraOnline(const char* DeviceID);
    int  numCameraOnline();
    CameraDevice getCameraDeviceNode(const char* DeviceID);
    std::string getCameraDeviceIPAddr(const char* DeviceID);
    int  getCameraDevicePort(const char* DeviceID);
    void removeCameraDevice(const char* DeviceID);

    struct{
        char sip_id[20];
        int cid;
        int did;
    }session_id[IPC_MAX];

    std::list<CameraDevice> getDeviceList(){return mDeviceList;}
    std::vector<struct st_call_info>call_info_list;
    std::list<std::string>invite_platform_list;

    ///根据ssrc查找对应的videoChannel
    VideoChannel* getVideoChannel(int ssrc);
    RtpReceiver * getRtpReceiver(){return mRtpReceiver;}

    std::string m_StartAlarmPriority;
    std::string m_EndAlarmPriority;
    std::string m_AlarmMethod, m_StartTime, m_EndTime;
    void setAlarmPriority(std::string sa, std::string ea, std::string am, std::string st, std::string et){
        m_StartAlarmPriority=sa;m_EndAlarmPriority=ea;m_AlarmMethod=am;m_StartTime=st;m_EndTime=et;
    }

protected:
    void run(); //线程执行函数

private:
    char SERVER_SIP_ID[256];
    char GB_PASSWORD[36];
    char GB_REALM[36];

    char LOCAL_IP[36];
    int LOCAL_PORT;
    int db_item_index;

    int g_register_id;

    int SN = 1;
    int SN_C = 1;
    struct eXosip_t *eCtx;

    int call_cid;
    int call_did;

    RtpReceiver *mRtpReceiver; //接收rtp流的线程

    bool mIsStop;          //是否收到停止命令
    bool mIsThreadRunning; //现在是否在运行
    std::mutex mutexDeviceList;

    std::map<int, VideoChannel*>  mDeviceVideoChannelMap; //rtp invite的ssrc和ChannelNode的映射表
    std::list<CameraDevice> mDeviceList; //设备列表

    void Register401Unauthorized(struct eXosip_t * peCtx, eXosip_event_t *je);
    void RegisterSuccess(struct eXosip_t * peCtx,eXosip_event_t *je);
    void RegisterFailed(struct eXosip_t * peCtx,eXosip_event_t *je);

    void Response(struct eXosip_t * peCtx,eXosip_event_t *je, int value); //答复相机的命令
    void Response403(struct eXosip_t * peCtx,eXosip_event_t *je); //答复403
    void Response200(struct eXosip_t * peCtx,eXosip_event_t *je); //答复200OK

    void ResponseCallAck(struct eXosip_t * peCtx, eXosip_event_t *je);

    int SendQueryCatalog(struct eXosip_t *peCtx , CameraDevice deviceNode); //请求设备目录
    int SendQueryDeviceInfo(struct eXosip_t *peCtx, CameraDevice deviceNode);
    int SendQueryDeviceStatus(struct eXosip_t *peCtx, CameraDevice deviceNode);
    int SendQueryDeviceConfigBasic(struct eXosip_t *peCtx, CameraDevice deviceNode);
    int SendQueryDeviceConfigVideo(struct eXosip_t *peCtx, CameraDevice deviceNode);
    int SendQueryRecordInfo(struct eXosip_t *peCtx, CameraDevice deviceNode);

    void GetParentParam(char* sip_id, char* ip_addr, int *ip_port);

    int eXosip_register(eXosip_t *context,int expires, bool authon);  /*expires/注册消息过期时间，单位为秒*/
    void start_sip_client(struct eXosip_t *eCtx, int expires);

    bool _register_success = false;
    struct HostDevice hostDeviceInfo;

    //请求视频信息，SDP信息
    int SendInvitePlay(struct eXosip_t *peCtx, const VideoChannel *channelNode);
    int SendInvitePlay(struct eXosip_t *peCtx, CameraDevice deviceNode);

    ///设置invite请求结束
    bool setCallFinished(int callId);
    int  getCallCid(const char *platform_id, const char *target_id);
    int  getCallDid(const char *platform_id, const char *target_id);

    int SendBye(struct eXosip_t *peCtx, CameraDevice deviceNode);
    int SendBye(struct eXosip_t *peCtx, int index);

    ///用于输出到界面上的回调函数
private:
    GB28181ServerEventHandle *mGB28181ServerEventHandle; //回调函数 用于传递信息给界面

    void receiveMessage(const char *deviceID, const MessageType &type, const char *msgBody);  //接收到消息

};

#endif // GB28181SERVER_H
