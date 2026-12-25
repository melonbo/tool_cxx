#ifndef QPLATFORM_H
#define QPLATFORM_H

#include <QTimer>
#include "common.h"
#include "server/GB28181Server/GB28181Server.h"
#include "client/device.h"
#include "EventHandle/EventHandle.h"


namespace Ui {
class QPlatform;
}

struct MessageNode
{
    QString deviceID;
    MessageType type;
    QString msgBody;
};

class QPlatform : public QObject, GB28181ServerEventHandle
{
    Q_OBJECT

public:
    explicit QPlatform(void *parent = 0);
    ~QPlatform();

    void startGB28181Server();
    void startGB28181Client();

protected:
    void onReceiveMessage(const char *deviceID, const MessageType &type, const char *msgBody);  //接收到消息
    void onParentInvite(const char *platform_id, const char *target_id);
    void onParentBye(const char *platform_id, const char *target_id);
    int  onGetDeviceNodeNum();
    void setAlarmPriority(std::string sa, std::string ea, std::string am, std::string st, std::string et){
        mGB28181Server->setAlarmPriority(sa, ea, am, st, et);
    }
    bool isDeviceOnline(const char* deviceID);
    void setSubscribeSNCatlog(std::string sn){sn_sub_catlog = sn;}
    std::string getSubscribeSNCatlog(){return sn_sub_catlog;}
    /// 以上几个函数是在子线程中调用的，因此不能在函数中直接操作界面，
    /// 需要转移到主线程函数中操作，采用信号槽的方式来转移到主线程
signals:
    void sig_receiveMessage(const QString &deviceID, const MessageType &type, const QString &msgBody);  //接收到消息
    void sig_sendCatalogAllDevice();

private slots:
    void slotReceiveMessage(const QString &deviceID, const MessageType &type, const QString &msgBody);  //接收到消息

private:
    GB28181Server *mGB28181Server; //28181服务
    Device *mGB28181Client_01 = NULL;
    Device *mGB28181Client_02 = NULL;
    std::string str_tmp;
    std::string sn_sub_catlog;
    VideoChannel channelNode;//can not get stream channel from haikang ipc

private:
    QList<MessageNode> mMessageList; //收到的消息列表

private slots:
    void slot_timer_clock();

private:
    QTimer *timerClock;
};

#endif // QPLATFORM_H
