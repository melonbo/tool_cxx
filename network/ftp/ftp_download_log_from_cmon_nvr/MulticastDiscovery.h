#ifndef MULTICASTDISCOVERY_H
#define MULTICASTDISCOVERY_H

#include <QObject>
#include <QUdpSocket>
#include <QHostAddress>

class MulticastDiscovery : public QObject
{
    Q_OBJECT
public:
    explicit MulticastDiscovery(QObject *parent = nullptr);
    ~MulticastDiscovery();

    void setSendAddress(const QString& addr, int port);
    void setReceiveAddress(const QString& addr, int port);
    void start();
    void stop();
    bool isRunning() const;

    QStringList getDiscoveredServers() const;
    void clearDiscoveredServers();

signals:
    void sigServerDiscovered(QString ip);
    void sigDiscoveryStarted();
    void sigDiscoveryStopped();

private slots:
    void onReadyRead();

private:
    QUdpSocket* m_udpSocket;
    QHostAddress m_sendAddr;
    int m_sendPort;
    QHostAddress m_recvAddr;
    int m_recvPort;
    QStringList m_discoveredServers;
    bool m_isRunning;

    void sendHello();
};

#endif // MULTICASTDISCOVERY_H