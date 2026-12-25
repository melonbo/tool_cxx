#ifndef WIDGET_H
#define WIDGET_H

#include <QFrame>
#include <QFont>
#include <QLabel>
#include <QPushButton>
#include <QLineEdit>
#include <QHBoxLayout>
#include <QVBoxLayout>
#include <QRegExp>
#include <QRegExpValidator>
#include <QTextBrowser>
#include <QMessageBox>

#include "ssh.h"

class Widget : public QFrame
{
    Q_OBJECT
public:
    Widget();

signals:
    /**
     * @brief sigSend   发送指令
     * @param cmd       指令
     */
    void sigSend(QString cmd);

    /**
     * @brief sigDisconnected  断开 SSH 连接
     */
    void sigDisconnected();

public slots:
    /**
     * @brief connectStateChanged           SSH 连接状态改变
     * @param state                         true: 连接,  false: 断开
     * @param ip                            IP 地址
     * @param port                          端口号
     */
    void connectStateChanged(bool state, QString ip, int port);

    /**
     * @brief dataArrived                   执行指令输出
     * @param msg                           信息
     * @param ip                            IP 地址
     * @param port                          端口号
     */
    void dataArrived(QString msg, QString ip, int port);

    /**
     * @brief sshConnect                    快速连接/断开
     */
    void sshConnect();

    /**
     * @brief executeCmd                    执行指令
     */
    void executeCmd();

    void clearText();
private:
    // 初始化界面
    void initUI();
    // 创建 ssh
    Ssh * ssh;
    // 字体
    QFont font;
    // 主机
    QLabel * hostLabel;
    QLineEdit * hostLineEdit;
    // 端口
    QLabel * portLabel;
    QLineEdit * portLineEdit;
    // 用户名
    QLabel * userNameLabel;
    QLineEdit * userNameLineEdit;
    // 密码
    QLabel * passwdLabel;
    QLineEdit * passwdLineEdit;
    // 连接状态
    QLabel * linkStateLabel;
    // 快速连接
    QPushButton * linkBtn;
    // 指令
    QLabel * cmdLabel;
    // 指令
    QLineEdit * cmdLineEdit;
    //清空
    QPushButton * clearBtn;
    // 输出信息
    QTextBrowser * textBrowser;
};

#endif // WIDGET_H
