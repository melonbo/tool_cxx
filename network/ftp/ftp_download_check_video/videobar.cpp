#include "videobar.h"
#include <QPainter>
#include <QStyleOption>
#include <thread>
#include <QDebug>
#include <QApplication>
#include <QDateTime>

extern char channelName_CD1[30][10];
extern char channelName_BJ6[22][10];
extern char channelName_BJ15[18][10];
extern char channelName_TJ2[32][10];
extern char channelName_SY3[32][10];
extern char channelName_NB8[38][10];

extern char (*channelName)[10];

VideoBar::VideoBar(QWidget *parent)
    : QWidget(parent)
{
    bar_num = 0;
    this->resize(1024,768);
    this->setStyleSheet("QWidget{background-color:#808080;}");
    pushButtonExit = new QPushButton(this);
    pushButtonLastDay = new QPushButton(this);
    pushButtonNextDay = new QPushButton(this);

    labelDate = new QLabel(this);
    labelTips = new QLabel(this);

    //pushButtonExit->setText(QApplication::translate("Form", "\351\200\200\345\207\272", Q_NULLPTR));
//    QStyle* style = QApplication::style();
//    QIcon icon = style->standardIcon(QStyle::SP_DialogCloseButton);
//    pushButtonExit->setIcon(icon);
//    pushButtonExit->setIconSize(pushButtonExit->rect().size());
    connect(pushButtonExit, SIGNAL(clicked(bool)), this, SLOT(close()));
    connect(pushButtonLastDay, SIGNAL(clicked(bool)), this, SLOT(slot_pushButtonLastDay()));
    connect(pushButtonNextDay, SIGNAL(clicked(bool)), this, SLOT(slot_pushButtonNextDay()));
    this->hide();
}

void VideoBar::feedSandBox(int channels, int year, int month, int day)
{
    m_channels = channels;
    m_year = year;
    m_month = month;
    m_day = day;
    printf("find video file, time %04d-%02d-%02d, channels %d\n", m_year, m_month, m_day, bar_num);
    bar_num = channels;
    showing = true;

    std::thread th=std::thread([&](){
        isBusy = true;
        for(int i=0; i < bar_num; i++)
        {
            if(!showing) break;
            memset(sandBox[i], 0, sizeof(sandBox[i]));
            memset(sandBox_bei[i], 0, sizeof(sandBox_bei[i]));
            getVideoByChannel(sandBox[i], i, m_year, m_month, m_day, "zhu.txt");
            getVideoByChannel(sandBox_bei[i], i, m_year, m_month, m_day, "bei.txt");
            update();
        }
        isBusy = false;
    });
    th.detach();
}

void VideoBar::paintEvent(QPaintEvent *event)
{
    pushButtonLastDay->setGeometry(this->width()-62,200,50,80);
    pushButtonNextDay->setGeometry(this->width()-62,400,50,80);
    pushButtonExit->setGeometry(   this->width()-62,600,50,80);
    labelDate->setGeometry(this->width()-75,10,100,80);
    labelTips->setGeometry(this->width()/2-150, this->height()/2-50, 300, 100);

    pushButtonLastDay->setText("上\n一\n天");
    pushButtonNextDay->setText("下\n一\n天");
    pushButtonExit->setText("退\n出");
    labelDate->setText(QString("当前日期\n%1%2%3").arg(m_year).arg(m_month, 2, 10, QChar('0')).arg(m_day, 2, 10, QChar('0')));

    if(isBusy){
        QFont font;
        font.setPointSize(26);
        labelTips->setFont(font);
        labelTips->setText("计算中 ...");
        labelTips->setStyleSheet("background-color: rgba(0, 0, 0, 0);");
        labelTips->show();
    }
    else{
        labelTips->hide();
    }

    start_point.setX(0);
    start_point.setY(this->height()-30);
    bar_offset_y = (this->height()-30*2)/bar_num;
    bar_thickness = 20;
    ruler_len = this->width()/100*98;

    ruler_step_ = ruler_len/RULER_SCALE_COUNT;//1刻度值多少个像素值
    ruler_len = ruler_step_*RULER_SCALE_COUNT;
    start_point.setX((this->width()-ruler_len)/2);

    Q_UNUSED(event)
    QStyleOption opt;
    opt.init(this);
    QPainter p(this);
    style()->drawPrimitive(QStyle::PE_Widget, &opt, &p, this);
    drawRuler(p);

    //qDebug() << "start point: " << start_point << this->width() << this->height() << ruler_len << ruler_step_ << bar_offset_y;
    for(int i=1; i<=bar_num; i++)
        drawBar(p, i*bar_offset_y, bar_thickness, i);
}

void VideoBar::drawRuler(QPainter &p)
{
    int ruler_x=0;
    int ruler_y=start_point.y();

    p.setPen(QPen(Qt::white, 1, Qt::SolidLine, Qt::RoundCap));

    p.drawLine(start_point.x(),start_point.y(),start_point.x()+ruler_len,start_point.y());


   for(int i=0;i<=RULER_SCALE_COUNT;i++)
   {
     ruler_x = start_point.x()+i*ruler_step_;
     if(i%12==0)
     {
         p.setPen(QPen(Qt::white, 2, Qt::SolidLine, Qt::RoundCap));
         p.drawLine(ruler_x,ruler_y,ruler_x,ruler_y-10);
         p.drawText(ruler_x,ruler_y+20,QString::number((int)i/12));
     }
     else
     {
         p.setPen(QPen(Qt::white, 1, Qt::SolidLine, Qt::RoundCap));
         p.drawLine(ruler_x,ruler_y,ruler_x,ruler_y-5);
     }
   }
}

void VideoBar::drawBar(QPainter &p, int offset_y, int thickness, int num)
{
    p.setPen(QPen(QColor("#666666"), thickness, Qt::SolidLine, Qt::FlatCap));//background color
    p.drawLine(start_point.x(),start_point.y()-offset_y,start_point.x()+ruler_len,start_point.y()-offset_y);

    for(int i=0;i<RULER_SCALE_COUNT-1;i++)
    {
        if(sandBox[num-1][i]==1)
        {
            p.setPen(QPen(QColor("#aa0000"), thickness/2, Qt::SolidLine, Qt::FlatCap));//foreground color
            p.drawLine(start_point.x()+i*ruler_step_, start_point.y()-offset_y-5, start_point.x()+(i+1)*ruler_step_, start_point.y()-offset_y-5);
        }
        if(sandBox_bei[num-1][i]==1)
        {
            p.setPen(QPen(QColor("#0000aa"), thickness/2, Qt::SolidLine, Qt::FlatCap));//foreground color
            p.drawLine(start_point.x()+i*ruler_step_, start_point.y()-offset_y+5, start_point.x()+(i+1)*ruler_step_, start_point.y()-offset_y+5);
        }
    }

    p.setPen(QPen(Qt::white, 1, Qt::SolidLine, Qt::RoundCap));
    p.drawText(0,start_point.y()-offset_y-thickness/2, start_point.x(), 20, Qt::AlignHCenter|Qt::AlignTop, (char*)channelName[num-1]);
    //p.drawRect(0,start_point.y()-offset_y-thickness/2, start_point.x(), 20);
    //qDebug() << "draw text offset " << start_point.y()-offset_y-thickness/2 << start_point.y()-offset_y;
}

void VideoBar::mousePressEvent(QMouseEvent *event)
{
    qDebug("VideoBar mouse press (%d,%d)", event->globalX(), event->globalY());
//    showing = false;
//    close();
}

void VideoBar::getVideoByChannel2(char* sandBox, int channel, int year, int month, int day, char* file_name)
{
    channel = channel+1;
    QList <QByteArray> fileList;
    QFile *file = new QFile;
    file->setFileName(file_name);
    QString border_left = QString("%1-%2%3%4-000000").arg(channel,2,10,QLatin1Char('0')).arg(year).arg(month,2,10,QLatin1Char('0')).arg(day,2,10,QLatin1Char('0'));//("01-20220606-000000");
    QString border_right = QString("%1-%2%3%4-000000").arg(channel,2,10,QLatin1Char('0')).arg(year).arg(month,2,10,QLatin1Char('0')).arg(day+1,2,10,QLatin1Char('0'));("01-20220607-000000");

    QDateTime dateTime;
    QString clock_zero = QString("%1-%2-%3 00:00:00").arg(year).arg(month,2,10,QLatin1Char('0')).arg(day,2,10,QLatin1Char('0'));
    int second_start = dateTime.fromString(clock_zero, "yyyy-MM-dd hh:mm:ss").toTime_t()+8*60*60;
    //qDebug() << clock_zero << second_start;

    if(file->open(QIODevice::ReadOnly))
    {
        while(!file->atEnd())
        {
            QByteArray line = file->readLine();
            QString name = line.mid(48+project_name_len, 18);

            if(name >= QString(border_left) && name <= QString(border_right))
            {
                fileList << line;
                //qDebug() << "find video file : " << line;
            }
            line.clear();
        }

        file->close();
    }
    else
    {
        qDebug() << "open videoList file failed, " << file->errorString();
    }

    int num = fileList.size();
    int seconds_all_files = 0;
    //qDebug() << "find video list, channel" << channel << "file num " << num << "date" << year << month << day;
    for (int i=0; i<num; i++)
    {
        //qDebug() << fileList.at(i);
        QStringList strlist = QString(fileList.at(i)).split(" ");
        QString file_name = strlist[0];
        QString str_size = strlist[1];
        QString start_time = strlist[2];
        QString stop_time = strlist[3];
        QString start_time_format = QDateTime::fromTime_t(QString(strlist[2]).toInt()).toString("yyyy-MM-dd hh:mm:ss");
        QString stop_time_format = QDateTime::fromTime_t(QString(strlist[3]).toInt()).toString("yyyy-MM-dd hh:mm:ss");
        int start_time_seconds = start_time.toInt();
        int stop_time_seconds = stop_time.toInt();
        //qDebug() << start_time_format << stop_time_format << start_time_seconds << stop_time_seconds << second_start;
        int seconds = stop_time_seconds-start_time_seconds+1;
        seconds_all_files += seconds;
        if(seconds<0 || seconds>24*60*60)
        {
            qDebug() << "video file duration abnomal" << seconds << fileList.at(i);
            continue;
        }

        for(int i=start_time_seconds-second_start;i<stop_time_seconds-second_start;i+=300)
        {
            if(i/300 >= RULER_SCALE_COUNT)
            {
                continue;
            }
            sandBox[i/300] = 1;
        }
    }
    //qDebug() << QByteArray(sandBox, 24*12);
    printf("channel %02d, date %04d-%02d-%02d, video length %d seconds\n", channel, year, month, day, seconds_all_files);
}

void VideoBar::getVideoByChannel(char* sandBox, int channel, int year, int month, int day, char* file_name)
{
    channel = channel+1;

    int num = 0;
    int seconds_all_files = 0;
    int start_time_seconds = 0;
    int stop_time_seconds = 0;
    std::string record_name;

    if(strcmp(file_name, "zhu.txt")==0)
        num = recordFiles_zhu[channel].size();
    else
        num = recordFiles_bei[channel].size();

    QDateTime dateTime;
    QString clock_zero = QString("%1-%2-%3 00:00:00").arg(year).arg(month,2,10,QLatin1Char('0')).arg(day,2,10,QLatin1Char('0'));
    int range_second_start = dateTime.fromString(clock_zero, "yyyy-MM-dd hh:mm:ss").toTime_t()+8*60*60;
    int range_second_stop = range_second_start+24*60*60;

//    for (int i=0; i<num; i++)
//    {
//        if(strcmp(file_name, "zhu.txt")==0){
//            start_time_seconds = recordFiles_zhu[channel].at(i).start;
//            stop_time_seconds = recordFiles_zhu[channel].at(i).stop;
//            record_name = recordFiles_zhu[channel].at(i).name;
//        }else{
//            start_time_seconds = recordFiles_bei[channel].at(i).start;
//            stop_time_seconds = recordFiles_bei[channel].at(i).stop;
//            record_name = recordFiles_bei[channel].at(i).name;
//        }

//        int seconds = stop_time_seconds-start_time_seconds+1;
//qDebug() << file_name << record_name.c_str();
//        if(seconds<0 || seconds>24*60*60)
//        {
//            qDebug() << "video file duration abnomal" << seconds;
//            continue;
//        }
//    }

    for (int i=0; i<num; i++)
    {
        if(strcmp(file_name, "zhu.txt")==0){
            start_time_seconds = recordFiles_zhu[channel].at(i).start;
            stop_time_seconds = recordFiles_zhu[channel].at(i).stop;
            record_name = recordFiles_zhu[channel].at(i).name;
        }else{
            start_time_seconds = recordFiles_bei[channel].at(i).start;
            stop_time_seconds = recordFiles_bei[channel].at(i).stop;
            record_name = recordFiles_bei[channel].at(i).name;
        }

        if(start_time_seconds < range_second_start)
            continue;
        if(stop_time_seconds > range_second_stop)
            continue;

        int seconds = stop_time_seconds-start_time_seconds+1;

        if(seconds<0 || seconds>24*60*60)
        {
            qDebug() << "video file duration abnomal" << seconds << start_time_seconds << stop_time_seconds;
            continue;
        }

        seconds_all_files += seconds;

        for(int i=start_time_seconds-range_second_start;i<stop_time_seconds-range_second_start;i+=300)
        {
            if(i/300 >= RULER_SCALE_COUNT)
            {
                continue;
            }
            sandBox[i/300] = 1;
        }
    }
    //qDebug() << QByteArray(sandBox, 24*12);
    printf("channel %02d, date %04d-%02d-%02d, video length %d seconds, %s\n", channel, year, month, day, seconds_all_files, file_name);
}

void VideoBar::slot_pushButtonLastDay()
{
    if(isBusy) return;

    QDate date(m_year, m_month, m_day);
    QDate lastday = date.addDays(-1);
    m_year = lastday.year();
    m_month = lastday.month();
    m_day = lastday.day();
    labelDate->setText(QString("当前日期\n%1%2%3").arg(m_year).arg(m_month, 2, 10, QChar('0')).arg(m_day, 2, 10, QChar('0')));

    feedSandBox(m_channels, m_year, m_month, m_day);
}

void VideoBar::slot_pushButtonNextDay()
{
    if(isBusy) return;

    QDate date(m_year, m_month, m_day);
    QDate nextday = date.addDays(1);
    m_year = nextday.year();
    m_month = nextday.month();
    m_day = nextday.day();
    labelDate->setText(QString("当前日期\n%1%2%3").arg(m_year).arg(m_month, 2, 10, QChar('0')).arg(m_day, 2, 10, QChar('0')));

    feedSandBox(m_channels, m_year, m_month, m_day);
}

void VideoBar::keyPressEvent(QKeyEvent *event){
   switch(event->key()){
     case Qt::Key_Escape:
       this->close();
       break;
    default:
       QWidget::keyPressEvent(event);
   }
}
