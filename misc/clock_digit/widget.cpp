#include "widget.h"
#include "ui_widget.h"
#include <QDateTime>

Widget::Widget(QWidget *parent) :
    QWidget(parent),
    ui(new Ui::Widget)
{
    ui->setupUi(this);
    this->setWindowTitle("clock");

    timer_clock = new QTimer(this);
    connect(timer_clock, SIGNAL(timeout()), this, SLOT(slot_timer_clock()));
    timer_clock->start(10);

//    this->setGeometry(0, 0, ui->lcdNumber->width(), ui->lcdNumber->height());

    // 设置能显示的位数
    ui->lcdNumber->setDigitCount(23);
    // 设置显示的模式为十进制
    ui->lcdNumber->setMode(QLCDNumber::Dec);
    // 设置显示外观
    ui->lcdNumber->setSegmentStyle(QLCDNumber::Flat);
    // 设置样式
    ui->lcdNumber->setStyleSheet("border: 1px solid green; color: green; background: silver;text-align: center;");
}

Widget::~Widget()
{
    delete ui;
}

void Widget::slot_timer_clock()
{
    // 获取系统当前时间
    QDateTime dateTime = QDateTime::currentDateTime();
    // 显示的内容
    ui->lcdNumber->display(dateTime.toString("yyyy-MM-dd HH:mm:ss.zzz"));
}
