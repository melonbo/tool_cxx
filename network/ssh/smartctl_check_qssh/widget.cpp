#include "widget.h"

Widget::Widget()
{
    setStyleSheet("background-color:#2B2C2E;color:rgba(255,255,255,0.85);");
    setFixedHeight(400);
    resize(700,400);
    initUI();
}

void Widget::connectStateChanged(bool state, QString ip, int port)
{
    Q_UNUSED(ip);
    Q_UNUSED(port);
    qDebug() << "connectStateChanged " << state;
    if(state)
    {
        linkStateLabel->setStyleSheet("background-color:transparent;"
                                      "background-image: url(:/Images/normalIcon.png);"
                                      "background-repeat: no-repeat;"
                                      "background-position: center center;");
        cmdLineEdit->setEnabled(true);

        linkBtn->setText("断开");
        linkStateLabel->setStyleSheet("background-image: url(:/Images/normalIcon.png);"
                                      "background-repeat: no-repeat;"
                                      "background-position: center center;");
        hostLineEdit->setDisabled(true);
        portLineEdit->setDisabled(true);
        userNameLineEdit->setDisabled(true);
        passwdLineEdit->setDisabled(true);

    }
    else
    {
        linkStateLabel->setStyleSheet("background-color:transparent;"
                                      "background-image: url(:/Images/breakIcon.png);"
                                      "background-repeat: no-repeat;"
                                      "background-position: center center;");
        cmdLineEdit->setDisabled(true);

        linkBtn->setText("快速连接");
        linkStateLabel->setStyleSheet("background-image: url(:/Images/breakIcon.png);"
                                      "background-repeat: no-repeat;"
                                      "background-position: center center;");
        hostLineEdit->setEnabled(true);
        portLineEdit->setEnabled(true);
        userNameLineEdit->setEnabled(true);
        passwdLineEdit->setEnabled(true);
    }
}

void Widget::dataArrived(QString msg, QString ip, int port)
{
    Q_UNUSED(ip);
    Q_UNUSED(port);
    textBrowser->append(msg);
}

void Widget::sshConnect()
{
    if(hostLineEdit->text().trimmed().isEmpty() || portLineEdit->text().trimmed().isEmpty() ||
            userNameLineEdit->text().trimmed().isEmpty() /*|| passwdLineEdit->text().trimmed().isEmpty()*/)
    {
        QMessageBox::warning(0,"警告","登录信息未填写完整");
        return;
    }

    if(linkBtn->text() == "快速连接")
    {
        ssh = new Ssh(hostLineEdit->text(), portLineEdit->text().toUInt(), userNameLineEdit->text(), passwdLineEdit->text());
        connect(ssh, SIGNAL(sigConnectStateChanged(bool,QString,int)), this, SLOT(connectStateChanged(bool,QString,int)));
        connect(ssh, SIGNAL(sigDataArrived(QString,QString,int)), this, SLOT(dataArrived(QString,QString,int)));
        connect(this, SIGNAL(sigSend(QString)), ssh, SLOT(send(QString)));
        connect(this, SIGNAL(sigDisconnected()), ssh, SLOT(sshDisconnected()));
        ssh->init();
    }
    else
    {
        emit sigDisconnected();
    }
}

void Widget::executeCmd()
{
    if(cmdLineEdit->text().trimmed().isEmpty())
        return;

    if(!ssh->isEnableSSH())
    {
        qDebug() << "SSH 不可用！";
        return;
    }

    QString cmd = cmdLineEdit->text().trimmed();
    // 如果是 ls 命令，去除文字颜色，否则显示一些无关的符号
    if((cmd.left(2) == "ls") || (cmd.left(2) == "ll"))
        cmd += " --color=none";
    cmd += " \r\n";
    emit sigSend(cmd);
    cmdLineEdit->clear();
}

void Widget::clearText()
{
    textBrowser->clear();
}

void Widget::initUI()
{
    font.setPixelSize(16);
    font.setFamily("黑体");

    hostLabel = new QLabel;
    hostLabel->setFont(font);
    hostLabel->setText("主机(H)：");
    hostLabel->setFixedSize(90,32);
    hostLabel->setAlignment(Qt::AlignVCenter|Qt::AlignRight);

    hostLineEdit = new QLineEdit;
    font.setFamily("Times New Roman");
    hostLineEdit->setFixedSize(200,32);
    hostLineEdit->setFont(font);
    hostLineEdit->setAlignment(Qt::AlignCenter);
    hostLineEdit->setPlaceholderText("IP");
    hostLineEdit->setToolTip("请输入IP");
    QRegExp ipExp("((2[0-4]\\d|25[0-5]|[01]?\\d\\d?)\\.){3}(2[0-4]\\d|25[0-5]|[01]?\\d\\d?)");
    QRegExpValidator * ipVal = new QRegExpValidator(ipExp);
    hostLineEdit->setValidator(ipVal);
    hostLineEdit->setStyleSheet("background-color:rgba(255,255,255,0.05); border-radius: 3px; margin:0px;");
    hostLineEdit->setText("172.16.43.61");

    font.setFamily("黑体");
    portLabel = new QLabel;
    portLabel->setFont(font);
    portLabel->setText("端口(P)：");
    portLabel->setFixedSize(90,32);
    portLabel->setAlignment(Qt::AlignVCenter|Qt::AlignRight);

    portLineEdit = new QLineEdit;
    font.setFamily("Times New Roman");
    portLineEdit->setFixedSize(200,32);
    portLineEdit->setFont(font);
    portLineEdit->setAlignment(Qt::AlignCenter);
    portLineEdit->setPlaceholderText("端口号");
    portLineEdit->setToolTip("请输入端口号");
    QIntValidator * portVal = new QIntValidator(0,65535);
    portLineEdit->setValidator(portVal);
    portLineEdit->setStyleSheet("background-color:rgba(255,255,255,0.05); border-radius: 3px; margin:0px;");
    portLineEdit->setText("22");

    font.setFamily("黑体");
    userNameLabel = new QLabel;
    userNameLabel->setFont(font);
    userNameLabel->setText("用户名(U)：");
    userNameLabel->setFixedSize(90,32);
    userNameLabel->setAlignment(Qt::AlignVCenter|Qt::AlignRight);
    userNameLabel->setStyleSheet("margin:0px;");

    userNameLineEdit = new QLineEdit;
    font.setFamily("Times New Roman");
    userNameLineEdit->setFixedSize(200,32);
    userNameLineEdit->setFont(font);
    userNameLineEdit->setAlignment(Qt::AlignCenter);
    userNameLineEdit->setPlaceholderText("用户名");
    userNameLineEdit->setToolTip("请输入用户名");
    QRegExp userNameExp("^[a-zA-Z0-9_][a-zA-Z0-9_]+$");
    QRegExpValidator * userNameVal = new QRegExpValidator(userNameExp);
    userNameLineEdit->setValidator(userNameVal);
    userNameLineEdit->setStyleSheet("background-color:rgba(255,255,255,0.05); border-radius: 3px; margin:0px;");
    userNameLineEdit->setText("root");

    font.setFamily("黑体");
    passwdLabel = new QLabel;
    passwdLabel->setFont(font);
    passwdLabel->setText("密码(W)：");
    passwdLabel->setFixedSize(90,32);
    passwdLabel->setAlignment(Qt::AlignVCenter|Qt::AlignRight);

    passwdLineEdit = new QLineEdit;
    font.setFamily("Times New Roman");
    passwdLineEdit->setFixedSize(200,32);
    passwdLineEdit->setFont(font);
    passwdLineEdit->setAlignment(Qt::AlignCenter);
    passwdLineEdit->setPlaceholderText("密码");
//    passwdLineEdit->setEchoMode(QLineEdit::Password);
    passwdLineEdit->setToolTip("请输入密码");
    passwdLineEdit->setStyleSheet("background-color:rgba(255,255,255,0.05); border-radius: 3px;margin:0px;");
    passwdLineEdit->setText("111111");

    linkStateLabel = new QLabel;
    linkStateLabel->setFixedSize(90,32);
    linkStateLabel->setStyleSheet("background-image: url(:/Images/breakIcon.png);"
                                  "background-repeat: no-repeat;"
                                  "background-position: center center;");

    linkBtn = new QPushButton;
    font.setFamily("黑体");
    linkBtn->setFont(font);
    linkBtn->setText("快速连接");
    linkBtn->setStyleSheet("QPushButton{background-color:qlineargradient(spread:pad, x1:0, y1:0, x2:0, y2:1, stop:0 #5EDCF8, stop:0.5 #82E5FB, stop:1 #06C9F4); color:rgb(255,255,255); border-radius:8px; margin:0px;}"
                           "QPushButton:pressed{background-color:qlineargradient(spread:pad, x1:0, y1:0, x2:0, y2:1, stop:0 #c0c0c0, stop:1 #808080); color:rgb(255,255,255); border-radius:8px; margin:0px;}"
                           "QPushButton:disabled{background-color:qlineargradient(spread:pad, x1:0, y1:0, x2:0, y2:1, stop:0 #c0c0c0, stop:1 #808080); color:rgb(255,255,255); border-radius:8px; margin:0px;}");
    linkBtn->setFixedSize(112,32);
    connect(linkBtn, SIGNAL(clicked()), this, SLOT(sshConnect()));

    textBrowser = new QTextBrowser;
    font.setFamily("Times New Roman");
    textBrowser->setFont(font);
    textBrowser->setStyleSheet("background-color:rgba(255,255,255,0.05); border-radius: 3px;margin:0px;");

    cmdLabel = new QLabel;
    font.setFamily("黑体");
    cmdLabel->setFont(font);
    cmdLabel->setText("指令(回车执行)：");
    cmdLabel->setFixedSize(140,32);
    cmdLabel->setAlignment(Qt::AlignVCenter|Qt::AlignRight);

    cmdLineEdit = new QLineEdit;
    font.setFamily("Times New Roman");
    cmdLineEdit->setFixedHeight(32);
    cmdLineEdit->setFont(font);
    cmdLineEdit->setAlignment(Qt::AlignCenter);
    cmdLineEdit->setPlaceholderText("指令");
    cmdLineEdit->setToolTip("请输入指令");
    cmdLineEdit->setStyleSheet("background-color:rgba(255,255,255,0.05); border-radius: 3px; margin:0px;");
    connect(cmdLineEdit, SIGNAL(returnPressed()), this, SLOT(executeCmd()));

    clearBtn = new QPushButton;
    font.setFamily("黑体");
    clearBtn->setFont(font);
    clearBtn->setText("清空");
    clearBtn->setStyleSheet("QPushButton{background-color:qlineargradient(spread:pad, x1:0, y1:0, x2:0, y2:1, stop:0 #5EDCF8, stop:0.5 #82E5FB, stop:1 #06C9F4); color:rgb(255,255,255); border-radius:8px; margin:0px;}"
                           "QPushButton:pressed{background-color:qlineargradient(spread:pad, x1:0, y1:0, x2:0, y2:1, stop:0 #c0c0c0, stop:1 #808080); color:rgb(255,255,255); border-radius:8px; margin:0px;}"
                           "QPushButton:disabled{background-color:qlineargradient(spread:pad, x1:0, y1:0, x2:0, y2:1, stop:0 #c0c0c0, stop:1 #808080); color:rgb(255,255,255); border-radius:8px; margin:0px;}");
    clearBtn->setFixedSize(60,32);
    connect(clearBtn, SIGNAL(clicked()), this, SLOT(clearText()));

    QHBoxLayout * hostLayout = new QHBoxLayout;
    hostLayout->setMargin(0);
    hostLayout->setContentsMargins(5,5,5,5);
    hostLayout->setSpacing(0);
    hostLayout->addWidget(hostLabel);
    hostLayout->addWidget(hostLineEdit);

    QHBoxLayout * portLayout = new QHBoxLayout;
    portLayout->setMargin(0);
    portLayout->setContentsMargins(5,5,5,5);
    portLayout->setSpacing(0);
    portLayout->addWidget(portLabel);
    portLayout->addWidget(portLineEdit);

    QHBoxLayout * userNameLayout = new QHBoxLayout;
    userNameLayout->setMargin(0);
    userNameLayout->setContentsMargins(5,5,5,5);
    userNameLayout->setSpacing(0);
    userNameLayout->addWidget(userNameLabel);
    userNameLayout->addWidget(userNameLineEdit);

    QHBoxLayout * passwdLayout = new QHBoxLayout;
    passwdLayout->setMargin(0);
    passwdLayout->setContentsMargins(5,5,5,5);
    passwdLayout->setSpacing(0);
    passwdLayout->addWidget(passwdLabel);
    passwdLayout->addWidget(passwdLineEdit);

    QHBoxLayout * linkLayout = new QHBoxLayout;
    linkLayout->setMargin(0);
    linkLayout->setContentsMargins(5,5,5,5);
    linkLayout->setSpacing(20);
    linkLayout->addWidget(linkStateLabel);
    linkLayout->addWidget(linkBtn,0,Qt::AlignVCenter|Qt::AlignRight);

    QHBoxLayout * cmdLayout = new QHBoxLayout;
    cmdLayout->setMargin(0);
    cmdLayout->setContentsMargins(5,5,5,5);
    cmdLayout->setSpacing(0);
    cmdLayout->addWidget(cmdLabel);
    cmdLayout->addWidget(cmdLineEdit);
    cmdLayout->addSpacing(10);
    cmdLayout->addWidget(clearBtn);

    QVBoxLayout * leftLayout = new QVBoxLayout;
    leftLayout->setMargin(0);
    leftLayout->setContentsMargins(0,0,0,0);
    leftLayout->setSpacing(0);
    leftLayout->addLayout(hostLayout);
    leftLayout->addStretch(1);
    leftLayout->addLayout(portLayout);
    leftLayout->addStretch(1);
    leftLayout->addLayout(userNameLayout);
    leftLayout->addStretch(1);
    leftLayout->addLayout(passwdLayout);
    leftLayout->addStretch(1);
    leftLayout->addLayout(linkLayout);

    QHBoxLayout * topLayout = new QHBoxLayout;
    topLayout->setMargin(0);
    topLayout->setContentsMargins(0,0,0,0);
    topLayout->setSpacing(20);
    topLayout->addLayout(leftLayout);
    topLayout->addWidget(textBrowser);

    QVBoxLayout * mainLayout = new QVBoxLayout;
    mainLayout->setMargin(0);
    mainLayout->setContentsMargins(24,24,24,24);
    mainLayout->setSpacing(10);
    mainLayout->addLayout(topLayout,0);
    mainLayout->addLayout(cmdLayout);
    setLayout(mainLayout);
}
