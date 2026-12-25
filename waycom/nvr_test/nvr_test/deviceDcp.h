#ifndef DEVICEDCP_H
#define DEVICEDCP_H
#include <QLabel>
#include <QLineEdit>
#include <QGridLayout>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QResizeEvent>
#include <QShowEvent>
#include <QWidget>
#include <QString>
#include "CMulticastSocket.h"
#include "global.h"
#include <QPushButton>
#include <QTextEdit>
#include <QRegExp>
#include <QListWidget>
#include <QTimer>
#include <QStringList>

#define DCP_DATA_SIZE 108


class DeviceDcp : public QWidget
{
    Q_OBJECT
public:
    explicit DeviceDcp(QWidget *parent = nullptr);
    void initPiscDatagram();
    void sumCheck();
    void initUI();
    CMulticastSocket *socket;
    struct tagPiscProto piscDatagram;


private slots:
    void on_btn_send_data_clicked();
    void on_btn_parse_clicked();
    void on_btn_simple_gui_clicked();
    void resizeEvent(QResizeEvent *event);
    void showEvent(QShowEvent *event);
    void slot_get_clinet_addr(QString addr);
    void slot_timer_addr_list();
    void slot_timer_clock();

private:
    QLabel *label[DCP_DATA_SIZE];
    QLineEdit *lineEdit[DCP_DATA_SIZE];
    QGridLayout *gridLayout;
    QVBoxLayout *vboxLayout;
    QHBoxLayout *hboxLayout;
    QHBoxLayout *hboxLayout_02;
    QWidget *widget;
    QTextEdit *text_input;
    QStringList ipAddrList;
    QListWidget *addrListWidget;
    QTimer *timer_addr_list;
    QTimer *timer_clock;
    QPushButton *btn_simple_gui;
    QPushButton *btn_parse;
    QPushButton *btn_send_data;

signals:
    void sigSendData(char *data, int len);

};

#endif // DEVICEDCP_H
