#include "MulticastDiscovery.h"
#include <QDebug>

MulticastDiscovery::MulticastDiscovery(QObject *parent) : QObject(parent)
    , m_udpSocket(nullptr)
    , m_sendPort(9001)
    , m_recvPort(9011)
    , m_isRunning(false)
{
    m_sendAddr = QHostAddress("239.192.0.1");
    m_recvAddr = QHostAddress("239.192.0.11");
}

MulticastDiscovery::~MulticastDiscovery()
{
    stop();
}

void MulticastDiscovery::setSendAddress(const QString& addr, int port)
{
    m_sendAddr = QHostAddress(addr);
    m_sendPort = port;
}

void MulticastDiscovery::setReceiveAddress(const QString& addr, int port)
{
    m_recvAddr = QHostAddress(addr);
    m_recvPort = port;
}

void MulticastDiscovery::start()
{
    if (m_isRunning) {
        return;
    }

    m_discoveredServers.clear();

    m_udpSocket = new QUdpSocket(this);
    m_udpSocket->bind(QHostAddress::AnyIPv4, m_recvPort, QUdpSocket::ReuseAddressHint);
    m_udpSocket->setSocketOption(QAbstractSocket::MulticastLoopbackOption, 0);

    bool joined = m_udpSocket->joinMulticastGroup(m_recvAddr);
    if (!joined) {
        qErrnoWarning("加入组播组失败");
        delete m_udpSocket;
        m_udpSocket = nullptr;
        return;
    }

    connect(m_udpSocket, SIGNAL(readyRead()), this, SLOT(onReadyRead()));

    m_isRunning = true;
    sendHello();
    emit sigDiscoveryStarted();
}

void MulticastDiscovery::stop()
{
    if (!m_isRunning || !m_udpSocket) {
        return;
    }

    m_udpSocket->leaveMulticastGroup(m_recvAddr);
    m_udpSocket->close();
    delete m_udpSocket;
    m_udpSocket = nullptr;

    m_isRunning = false;
    emit sigDiscoveryStopped();
}

bool MulticastDiscovery::isRunning() const
{
    return m_isRunning;
}

QStringList MulticastDiscovery::getDiscoveredServers() const
{
    return m_discoveredServers;
}

void MulticastDiscovery::clearDiscoveredServers()
{
    m_discoveredServers.clear();
}

void MulticastDiscovery::sendHello()
{
    if (!m_udpSocket) {
        return;
    }
    m_udpSocket->writeDatagram("hello", m_sendAddr, m_sendPort);
}

void MulticastDiscovery::onReadyRead()
{
    if (!m_udpSocket) {
        return;
    }

    while (m_udpSocket->hasPendingDatagrams()) {
        QByteArray datagram;
        datagram.resize(m_udpSocket->pendingDatagramSize());

        QHostAddress senderAddr;
        m_udpSocket->readDatagram(datagram.data(), datagram.size(), &senderAddr);

        QString ip = senderAddr.toString();
        if (!m_discoveredServers.contains(ip)) {
            m_discoveredServers.append(ip);
            emit sigServerDiscovered(ip);
        }
    }
}