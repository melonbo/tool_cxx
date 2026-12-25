#include "devicePisc.h"
#include <QDesktopWidget>
#include <QStatusBar>
#include <QDebug>
#include <QMessageBox>
#include <QDateTime>
#include <QApplication>
#include <QLabel>

DevicePisc::DevicePisc(QWidget *parent) : QWidget(parent)
{
//    initPiscDatagram();
    socket = new CMulticastSocket;
    socket->setSendAddr("239.192.0.1", 9001);
    socket->setReceiveAddr("239.192.0.11", 9001);
    socket->initSocket();
    connect(this, SIGNAL(sigSendData(char*,int)), socket, SLOT(sendData(char*,int)));
    connect(socket, SIGNAL(sigClientAddr(QString)), this, SLOT(slot_get_clinet_addr(QString)));
}


void DevicePisc::initUI()
{
    this->setWindowTitle("device pisc");

    QString label_name;
    gridLayout = new QGridLayout();
    hboxLayout = new QHBoxLayout();
    vboxLayout = new QVBoxLayout(this);

    int line_num = 25;
    for(int i=0; i<PISC_DATA_SIZE; i++)
    {
        label_name = QString("B_%01").arg(i, 3, 10, QLatin1Char('0'));
        label[i] = new QLabel(label_name);
        label[i]->setAlignment(Qt::AlignCenter);

        label_name = QString("%1").arg(((unsigned char*)(&piscDatagram))[i], 2, 16, QLatin1Char('0'));
        lineEdit[i] = new QLineEdit();
        //lineEdit[i]->setText(label_name);
        lineEdit[i]->setAlignment(Qt::AlignCenter);

        if(i==8 || i==11 || i==12 || i==13 || i== 14)
        {
            lineEdit[i]->setStyleSheet("background-color:rgb(200,255,200);");
        }

        if(i==15 || i==16 || i==17 || i==18 || i== 19 || i== 20)
        {
            lineEdit[i]->setStyleSheet("background-color:rgb(200,200,255);");
        }

        if(i==91 || i==192 || i==197 || i==202 || i==206 || i==210)
        {
            lineEdit[i]->setStyleSheet("background-color:rgb(255,200,200);");
        }

        gridLayout->addWidget(label[i], (i/line_num)*2, i%line_num);
        gridLayout->addWidget(lineEdit[i], (i/line_num)*2+1, i%line_num);
    }

    label_loop = new QLabel(this);
    label_loop->setText(QString::number(0));

    radio_loop_send = new QRadioButton(this);
    radio_loop_send->setText("loop");
    radio_loop_send->setChecked(true);

    btn_simple_gui = new QPushButton(this);
    btn_simple_gui->setText("simplify");
    connect(btn_simple_gui, SIGNAL(clicked(bool)), this, SLOT(on_btn_simple_gui_clicked()));

    btn_parse = new QPushButton(this);
    btn_parse->setText("parse");
    btn_parse->setStyleSheet("QPushButton:pressed{background: #59BAFC;padding-left:1px;padding-top:1px;}");
    connect(btn_parse, SIGNAL(clicked(bool)), this, SLOT(on_btn_parse_clicked()));

    btn_send_data = new QPushButton(this);
    btn_send_data->setText("send");
    btn_send_data->setStyleSheet("QPushButton:pressed{background: #59BAFC;padding-left:1px;padding-top:1px;}");
    connect(btn_send_data, SIGNAL(clicked(bool)), this, SLOT(on_btn_send_data_clicked()));

    text_input = new QTextEdit(this);
    connect(text_input, SIGNAL(textChanged()), this, SLOT(on_btn_parse_clicked()));
    text_input->setText("7e8100fa0100000c020001ac100701140b11012100010000010100000000002960372137370160000100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000d4fe");
    on_btn_parse_clicked();

    QString tips;
    tips += "B_8: addr    ";
    tips += "B_11: IP    ";
    tips += "B_15: TIME    ";
    tips += "B_91: EMERGENCY    ";
    tips += "B_192: PRE_FIRE    ";
    tips += "B_197: FIRE    ";
    tips += "B_202: UNLOCK    ";
    tips += "B_206: BLOCK_CLOSE    ";
    tips += "B_210: BLOCK_OPEN    ";

    QLabel *label_tips = new QLabel(tips, this);

    addrListWidget = new QListWidget(this);
    addrListWidget->setFixedWidth(200);

    timer_addr_list = new QTimer(this);
    connect(timer_addr_list, SIGNAL(timeout()), this, SLOT(slot_timer_addr_list()));
    timer_addr_list->start(1000*3);

    timer_clock = new QTimer(this);
    connect(timer_clock, SIGNAL(timeout()), this, SLOT(slot_timer_clock()));
//    timer_clock->start(1000);

    timer_loop_send = new QTimer(this);
    connect(timer_loop_send, SIGNAL(timeout()), this, SLOT(slot_timer_loop_send()));

    hboxLayout_02 = new QHBoxLayout();
    hboxLayout_02->addWidget(addrListWidget);
    hboxLayout_02->addWidget(text_input);

    hboxLayout->addStretch(1);
    hboxLayout->addWidget(radio_loop_send);
    hboxLayout->addWidget(label_loop);
    hboxLayout->addWidget(btn_simple_gui);
    hboxLayout->addWidget(btn_parse);
    hboxLayout->addWidget(btn_send_data);
    vboxLayout->addLayout(hboxLayout_02);
    vboxLayout->addLayout(gridLayout);
    vboxLayout->addWidget(label_tips);
    vboxLayout->addLayout(hboxLayout);
    this->setLayout(vboxLayout);

}

void DevicePisc::initPiscDatagram()
{
    memset(&piscDatagram, 0, sizeof(struct tagPiscProto));
    unsigned char frame[PISC_DATA_SIZE] = {0x7e ,0x81 ,0x00 ,0xfa ,0x01 ,0x00 ,0x00 ,0x0c ,0x02 ,0x00 ,0x01 ,0xac ,0x10 ,0x07 ,0x01 ,0x14 ,0x0b ,0x11 ,0x01 ,0x21 ,0x00 ,0x01 ,0x00 ,0x00 ,0x01 ,0x01 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x29 ,0x60 ,0x37 ,0x21 ,0x37 ,0x37 ,0x01 ,0x60 ,0x00 ,0x01 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0x00 ,0xfe};
    memcpy(&piscDatagram, frame, PISC_DATA_SIZE);
}

void DevicePisc::on_btn_send_data_clicked()
{
    bool ok;
    char *data = (char*)(&piscDatagram);
    for(int i=0; i<PISC_DATA_SIZE; i++)
    {
        data[i] = lineEdit[i]->text().toInt(&ok,16);
    }

    QDateTime now = QDateTime::currentDateTime();
    piscDatagram.year = now.date().year() - 2000;
    piscDatagram.month = now.date().month();
    piscDatagram.day = now.date().day();
    piscDatagram.hour = now.time().hour();
    piscDatagram.minute = now.time().minute();
    piscDatagram.secend = now.time().second();

    sumCheck();
    text_input->setText(QByteArray(data, PISC_DATA_SIZE).toHex());
    //on_btn_parse_clicked();
    emit sigSendData((char*)(&piscDatagram), sizeof(struct tagPiscProto));

    if(radio_loop_send->isChecked())
    {
        timer_loop_send->start(1000);
    }

    loop_send += 1;
    label_loop->setText(QString::number(loop_send));
}

void DevicePisc::on_btn_parse_clicked()
{
    QString input_sting = text_input->toPlainText().remove(QRegExp("\\s"));

    for(int i=0; i<PISC_DATA_SIZE; i++)
    {
        lineEdit[i]->setText(input_sting.mid(i*2, 2));
    }
}

void DevicePisc::on_btn_simple_gui_clicked()
{
    static bool simple = false;
    static int gridLayout_h = gridLayout->geometry().height();
    int count = gridLayout->count();

    if(simple)
    {
        for(int i=0; i<count; i++)
            gridLayout->itemAt(i)->widget()->show();
        this->setFixedHeight(this->height() + gridLayout_h);
    }
    else
    {
        for(int i=0; i<count; i++)
            gridLayout->itemAt(i)->widget()->hide();
        this->setFixedHeight(this->height() - gridLayout_h);
    }
    simple = !simple;
}

void DevicePisc::resizeEvent(QResizeEvent *event)
{
}

void DevicePisc::showEvent(QShowEvent *event)
{
    static bool first = true;
    if(first)
    {
        first = !first;
        int desktop_width = QApplication::desktop()->screen(0)->width();
        int desktop_height = QApplication::desktop()->screen(0)->height();
        int frame_width  = this->frameGeometry().width();
        int frame_height  = this->frameGeometry().height();

        this->move((desktop_width-frame_width)/2, (desktop_height-frame_height)/2);
    }
}

void DevicePisc::sumCheck()
{
    piscDatagram.check = 0;
    for(int i=2; i<PISC_DATA_SIZE-2; i++)
        piscDatagram.check += ((unsigned char*)(&piscDatagram))[i];
}

void DevicePisc::slot_get_clinet_addr(QString addr)
{
    if(!ipAddrList.contains(addr))
    {
        ipAddrList.append(addr);
    }
}

void DevicePisc::slot_timer_addr_list()
{
    addrListWidget->clear();
    addrListWidget->addItems(ipAddrList);
    ipAddrList.clear();
}

void DevicePisc::slot_timer_clock()
{
    QDateTime now = QDateTime::currentDateTime();
    piscDatagram.year = now.date().year() - 2000;
    piscDatagram.month = now.date().month();
    piscDatagram.day = now.date().day();
    piscDatagram.hour = now.time().hour();
    piscDatagram.minute = now.time().minute();
    piscDatagram.secend = now.time().second();

    char *data = (char*)(&piscDatagram);
    sumCheck();
    text_input->clear();
    text_input->setText(QByteArray(data, PISC_DATA_SIZE).toHex());
    //on_btn_parse_clicked();
}

void DevicePisc::slot_timer_loop_send()
{
    on_btn_send_data_clicked();

    if(!radio_loop_send->isChecked())
    {
        timer_loop_send->stop();
    }
}
