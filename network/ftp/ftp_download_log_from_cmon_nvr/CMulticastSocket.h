#ifndef CMULTICASTSOCKET_H
#define CMULTICASTSOCKET_H
#include <QObject>
#include <QUdpSocket>

class CMulticastSocket : public QUdpSocket
{
    Q_OBJECT
public:
    CMulticastSocket();
    void initSocket();
    void initSocket(char *addr, int port);
    void setReceiveAddr(char *addr, int port);
    void setSendAddr(char *addr, int port);

public:
    QUdpSocket* udpSocket;
    QHostAddress multAddrReceive;
    int multPortReceive;
    QHostAddress multAddrSend;
    QHostAddress nvrAddr;
    int multPortSend;
public slots:
    void recvData();
    void sendData(char* data);
    void sendData(char* data, int len);
signals:
    sigClientAddr(QString addr);
};

#endif // CMULTICASTSOCKET_H
