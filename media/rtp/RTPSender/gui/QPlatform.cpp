#include "QPlatform.h"
#include <unistd.h>
#include <fcntl.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <arpa/inet.h>
#include <QDateTime>
#include "util.h"
#include "Device/CameraDevice.h"
#include <QDebug>
#include <qdebug.h>

extern char *table_client;
extern char *table_server;
extern Config conf;
extern QList <t_record_info> record_list;

Q_DECLARE_METATYPE(MessageType);
Q_DECLARE_METATYPE(CameraDevice);


QPlatform::QPlatform(void *parent)
{
    mGB28181Server = nullptr;

    timerClock = new QTimer(this);
    connect(timerClock, SIGNAL(timeout()), this, SLOT(slot_timer_clock()));
    timerClock->start(10*1000);

    qRegisterMetaType<MessageType>();
    qRegisterMetaType<CameraDevice>();

    connect(this, &QPlatform::sig_receiveMessage, this, &QPlatform::slotReceiveMessage);

    startGB28181Server();
    startGB28181Client();
}

QPlatform::~QPlatform()
{

}

///接收到消息
void QPlatform::onReceiveMessage(const char *deviceID, const MessageType &type, const char *msgBody)
{
//    qDebug()<<__FUNCTION__<<deviceID<<type<<msgBody;
    emit sig_receiveMessage(QString(deviceID), type, QString(msgBody));
}

void QPlatform::onParentInvite(const char *platform_id, const char *target_id)
{
    if(!mGB28181Server->isCameraOnline(target_id))
    {
        printf("do not find ipc %s to invite play\n", target_id);
        return;
    }

    CameraDevice node = mGB28181Server->getCameraDeviceNode(target_id);
    if(node.channelList.size())
    {
        printf("find ipc %s to invite play\n", target_id);
        mGB28181Server->doSendInvitePlay(platform_id, node.channelList.front());
    }
    else
    {
        printf("find ipc %s to invite play without video channel\n", target_id);
        mGB28181Server->doSendInvitePlay(platform_id, node);
    }
}

void QPlatform::onParentBye(const char *platform_id, const char *target_id)
{
    if(target_id)
    {
        mGB28181Server->doSendBye(platform_id, target_id);
    }
}

///接收到消息
void QPlatform::slotReceiveMessage(const QString &deviceID, const MessageType &type, const QString &msgBody)
{
    MessageNode node;
    node.deviceID = deviceID;
    node.type = type;
    node.msgBody = msgBody;
    mMessageList.append(node);

    QString msgType;

    if (type == MessageType_Register)
    {
        msgType = "Register";
    }
    else if (type == MessageType_KeepAlive)
    {
        msgType = "KeepAlive";
    }
    else if (type == MessageType_Catalog)
    {
        msgType = "Catalog";
    }
    else if (type == MessageType_DeviceInfo)
    {
        msgType = "DeviceInfo";
    }
    else if (type == MessageType_CallAnswer)
    {
        msgType = "CallAnswer";
    }
    else if (type == MessageType_CallFailed)
    {
        msgType = "CallFailed";
    }
    else if (type == MessageType_DeviceStatus)
    {
        msgType = "DeviceStatus";
    }
    else if (type == MessageType_ConfigBasicParam)
    {
        msgType = "ConfigBasicParam";
    }
    else if (type == MessageType_ConfigVideoParam)
    {
        msgType = "ConfigVideoParam";
    }
}

void QPlatform::startGB28181Server()
{
    mGB28181Server = new GB28181Server();

    mGB28181Server->setEventHandle(this);

    mGB28181Server->setLocalIp(conf.local_ip_in.c_str(), conf.local_port);

    mGB28181Server->setGBServerInfo(conf.local_sip.c_str(), conf.password.c_str(), conf.sip_realm.c_str());

    mGB28181Server->start(); //启动GB28181监听服务
}

void QPlatform::startGB28181Client()
{
    mGB28181Client_01 = new Device(conf.local_sip.c_str(), conf.local_ip_in.c_str(), conf.local_port,
                                conf.server_sip_01.c_str(), conf.server_ip_01.c_str(), conf.server_port,
                                conf.password.c_str(), 0, conf.sip_realm.c_str());
    mGB28181Client_01->setEventHandle(this);
    mGB28181Client_01->start_sip_client(3001);

    mGB28181Client_02 = new Device(conf.local_sip.c_str(), conf.local_ip_in.c_str(), conf.local_port,
                                conf.server_sip_02.c_str(), conf.server_ip_02.c_str(), conf.server_port,
                                conf.password.c_str(), 0, conf.sip_realm.c_str());
    mGB28181Client_02->setEventHandle(this);
    mGB28181Client_02->start_sip_client(3002);
}

int  QPlatform::onGetDeviceNodeNum()
{
    if(mGB28181Server)
        return mGB28181Server->numCameraOnline();
}

bool QPlatform::isDeviceOnline(const char* deviceID)
{
    if(mGB28181Server)
    {
        return mGB28181Server->isCameraOnline(deviceID);
    }
}

void QPlatform::slot_timer_clock()
{
    int sec=QDateTime::currentDateTime().toTime_t();
    //printf("%s\n", QDateTime::fromTime_t(sec).toString("yyyy-MM-dd hh:mm:ss").toLatin1().data());
    printf("\n");
    if(mGB28181Server)
        mGB28181Server->numCameraOnline();
    for(int i=0; i<conf.camera_count; i++)
    {
        if(mGB28181Server)
            mGB28181Server->isCameraOnline(ipc_list[i].DeviceID);
    }

    if(mGB28181Client_01)
        mGB28181Client_01->getStreamBridgeStat();

    if(mGB28181Client_02)
        mGB28181Client_02->getStreamBridgeStat();
    printf("\n");
}

