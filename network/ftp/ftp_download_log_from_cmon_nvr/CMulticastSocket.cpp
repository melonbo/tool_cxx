#include "CMulticastSocket.h"
#include <QByteArray>
#include <QMessageBox>

CMulticastSocket::CMulticastSocket()
{
    multAddrSend = "239.192.0.1";
    multPortSend = 9001;
    multAddrReceive  = "239.192.0.11";
    multPortReceive  = 9011;
}

void CMulticastSocket::setReceiveAddr(char *addr, int port)
{
    multAddrReceive = addr;
    multPortReceive = port;
}

void CMulticastSocket::setSendAddr(char *addr, int port)
{
    multAddrSend = addr;
    multPortSend = port;
}

void CMulticastSocket::initSocket()
{
    udpSocket = new QUdpSocket(this);
    udpSocket->bind(QHostAddress::AnyIPv4, 9011, QUdpSocket::ReuseAddressHint);
    udpSocket->setSocketOption(QAbstractSocket::MulticastLoopbackOption, 0);
    if (!udpSocket->joinMulticastGroup(multAddrReceive)){
        qErrnoWarning("Join to multicast group error!");
        qDebug() << multAddrReceive;
    }
    connect(udpSocket, SIGNAL(readyRead()), this, SLOT(recvData()));

    sendData("hello");
}

void CMulticastSocket::sendData(char *data)
{
    udpSocket->writeDatagram(data, multAddrSend, multPortSend);
}

void CMulticastSocket::sendData(char *data, int len)
{
    int ret = udpSocket->writeDatagram(data, len, multAddrSend, multPortSend);
    qDebug() << "send "<< ret << "bytes to " << multAddrSend << multPortSend;
    qDebug()<< QByteArray(data, len).toHex();
}

void CMulticastSocket::recvData()
{
    while(udpSocket->hasPendingDatagrams())
    {
        QByteArray datagram;
        datagram.resize(udpSocket->pendingDatagramSize());

        udpSocket->readDatagram(datagram.data(), datagram.size(),&nvrAddr);

        QString msg = datagram.data();
//        qDebug()<<msg<<" ## "<<multAddrSend;
//        qDebug() << nvrAddr;
        emit sigClientAddr(nvrAddr.toString());

    }
}




