#include "deviceDcp.h"
#include <QDesktopWidget>
#include <QStatusBar>
#include <QDebug>
#include <QMessageBox>
#include <QDateTime>
#include <QApplication>
#include <QLabel>

DeviceDcp::DeviceDcp(QWidget *parent) : QWidget(parent)
{
    socket = new CMulticastSocket;
    socket->setSendAddr("239.192.0.3", 9003);
    socket->initSocket();
    connect(this, SIGNAL(sigSendData(char*,int)), socket, SLOT(sendData(char*,int)));
}


void DeviceDcp::initUI()
{
    this->setWindowTitle("device dcp");

    QString label_name;
    gridLayout = new QGridLayout();
    hboxLayout = new QHBoxLayout();
    vboxLayout = new QVBoxLayout(this);

    int line_num = 25;
    for(int i=0; i<DCP_DATA_SIZE; i++)
    {
        label_name = QString("B_%01").arg(i, 3, 10, QLatin1Char('0'));
        label[i] = new QLabel(label_name);
        label[i]->setAlignment(Qt::AlignCenter);

        label_name = QString("%1").arg(((unsigned char*)(&piscDatagram))[i], 2, 16, QLatin1Char('0'));
        lineEdit[i] = new QLineEdit();
        lineEdit[i]->setText(label_name);
        lineEdit[i]->setAlignment(Qt::AlignCenter);

        gridLayout->addWidget(label[i], (i/line_num)*2, i%line_num);
        gridLayout->addWidget(lineEdit[i], (i/line_num)*2+1, i%line_num);
    }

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

    text_input = new QTextEdit(this);
    text_input->setText("7e8100fa0100000c010001ac1007011501140f270301000001010000000000296037213737016000010000000000010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000e5fe");
    on_btn_parse_clicked();

    QString tips;
    tips += "B_8: addr    ";
    tips += "B_11: IP    ";
    tips += "B_15: TIME    ";
    tips += "B_46: EMERGENCY    ";

    QLabel *label_tips = new QLabel(tips, this);

    addrListWidget = new QListWidget(this);
    addrListWidget->setFixedWidth(200);

    timer_addr_list = new QTimer(this);
    connect(timer_addr_list, SIGNAL(timeout()), this, SLOT(slot_timer_addr_list()));
    timer_addr_list->start(1000*3);

    timer_clock = new QTimer(this);
    connect(timer_clock, SIGNAL(timeout()), this, SLOT(slot_timer_clock()));
//    timer_clock->start(1000);

    hboxLayout_02 = new QHBoxLayout();
    hboxLayout_02->addWidget(addrListWidget);
    hboxLayout_02->addWidget(text_input);

    hboxLayout->addStretch(1);
    hboxLayout->addWidget(btn_simple_gui);
    hboxLayout->addWidget(btn_parse);
    hboxLayout->addWidget(btn_send_data);
    vboxLayout->addLayout(hboxLayout_02);
    vboxLayout->addLayout(gridLayout);
    vboxLayout->addWidget(label_tips);
    vboxLayout->addLayout(hboxLayout);
    this->setLayout(vboxLayout);

}

void DeviceDcp::on_btn_send_data_clicked()
{
    bool ok;
    char *data = (char*)(&piscDatagram);
    text_input->clear();
    for(int i; i<DCP_DATA_SIZE; i++)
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
    text_input->setText(QByteArray(data, DCP_DATA_SIZE).toHex());
    on_btn_parse_clicked();
    emit sigSendData((char*)(&piscDatagram), sizeof(struct tagPiscProto));
}

void DeviceDcp::on_btn_parse_clicked()
{
    QString input_sting = text_input->toPlainText().remove(QRegExp("\\s"));

    for(int i=0; i<DCP_DATA_SIZE; i++)
    {
        lineEdit[i]->setText(input_sting.mid(i*2, 2));
    }
}

void DeviceDcp::on_btn_simple_gui_clicked()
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

void DeviceDcp::resizeEvent(QResizeEvent *event)
{
}

void DeviceDcp::showEvent(QShowEvent *event)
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

void DeviceDcp::sumCheck()
{
    piscDatagram.check = 0;
    for(int i=2; i<DCP_DATA_SIZE-2; i++)
        piscDatagram.check += ((unsigned char*)(&piscDatagram))[i];
}

void DeviceDcp::slot_get_clinet_addr(QString addr)
{
    if(!ipAddrList.contains(addr))
        ipAddrList.append(addr);
}

void DeviceDcp::slot_timer_addr_list()
{
    addrListWidget->clear();
    addrListWidget->addItems(ipAddrList);
    ipAddrList.clear();
}

void DeviceDcp::slot_timer_clock()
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
    text_input->setText(QByteArray(data, DCP_DATA_SIZE).toHex());
    on_btn_parse_clicked();
}
