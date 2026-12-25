#ifndef VIDEOBAR_H
#define VIDEOBAR_H

#include <QWidget>
#include <QPushButton>
#include <QMouseEvent>
#include <QLabel>
#include "util.h"

#define RULER_SCALE_COUNT 288 //24*12;//多少个刻度线，60个刻度线一个单位值
#define SCALE_LINE_LENGTH 20 //刻度线长度

class VideoBar : public QWidget
{
    Q_OBJECT
public:
    explicit VideoBar(QWidget *parent = nullptr);

signals:

public slots:
    void slot_pushButtonLastDay();
    void slot_pushButtonNextDay();
public:
    void feedSandBox(int channels, int year, int month, int day);
    void setProjectNameLen(int len){project_name_len = len;}
protected:
    void paintEvent(QPaintEvent *event) override;
    void mousePressEvent(QMouseEvent *event) override;
    void keyPressEvent(QKeyEvent *event) override;
private:
    bool isBusy = true;
    int bar_speed_;
    int current_ruler_value_;
    int ruler_step_;
    int set_ruler_pix_;
    int warning_line_loc_pix_;
    QPoint start_point;
    int ruler_len;
    int bar_num;
    int bar_offset_y;
    int bar_thickness;
    int m_channels, m_year, m_month, m_day;
    char videoListFile[128];
    QPushButton *pushButtonExit;
    QPushButton *pushButtonNextDay;
    QPushButton *pushButtonLastDay;
    QLabel *labelDate;
    QLabel *labelTips;
    char sandBox[32*2][RULER_SCALE_COUNT];
    char sandBox_bei[32*2][RULER_SCALE_COUNT];
    bool showing;
    int project_name_len;
    void drawRuler(QPainter &p);
    void drawBarBackground(QPainter &p);
    void drawBar(QPainter &p, int offset_y, int thickness, int num);
    void getVideoByChannel(char* sandBox, int channel, int year, int month, int day, char* file_name);
    void getVideoByChannel2(char* sandBox, int channel, int year, int month, int day, char* file_name);
};

#endif // VIDEOBAR_H
