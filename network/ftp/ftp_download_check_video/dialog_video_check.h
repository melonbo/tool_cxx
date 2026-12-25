#ifndef DIALOG_VIDEO_CHECK_H
#define DIALOG_VIDEO_CHECK_H

#include <QDialog>
#include <QAbstractButton>
#include <QPen>
#include <QPainter>
#include <QtWidgets/QLabel>
#include <QProgressBar>
#include <QtDebug>
#include <QDateTime>
#include "util.h"

//#define BAR_NUM 40

struct st_video_info{
    int channel;
    int time_start;
    int time_stop;
};


namespace Ui {
class Dialog_video_check;
}

class CustomProgressBar : public QProgressBar {
    Q_OBJECT

public:
    CustomProgressBar(QWidget *parent = nullptr) : QProgressBar(parent) {
        setFixedSize(300, 10);  // 设置进度条的大小
//        setRange(0, 100);  // 设置进度条的范围为 0 到 100
    }

    void setProgressRange(int start, int end){
        range_min = start;
        range_max = end;
        setRange(0, range_max-range_min);
        update();
    }

    void setHighlightedRange(int start, int end) {
        m_start = start;
        m_end = end;
        update();  // 更新进度条并重绘
    }

    void setChannel(int num){
        channel = num;
    }

    void setPart(QPainter& painter, int start, int end);
    QDateTime getLastDay(){return datetime_last;}

protected:
    void paintEvent(QPaintEvent *event) override ;

public:
    QVector <struct st_video_info> vector_video_info;

private:
    int range_min = 0;
    int range_max = 0;
    int m_start = 0;  // 高亮区间的开始位置，默认为 0
    int m_end = 0;    // 高亮区间的结束位置，默认为 0
    int channel = 0;
    QDateTime datetime_last;
};

class Dialog_video_check : public QDialog
{
    Q_OBJECT

public:
    explicit Dialog_video_check(QWidget *parent = nullptr);
    ~Dialog_video_check();
    void gui_init();
    void drawRuler();
    void drawRuler_day();
    void drawRuler_month();
    void drawBar();
    void loadVideoInfo();
    void updateUITimeChange();

private slots:

    void on_radioButton_year_clicked();

    void on_radioButton_month_clicked();

    void on_radioButton_week_clicked();

    void on_radioButton_day_clicked();

    void on_pushButton_period_last_clicked();

    void on_pushButton_period_next_clicked();

protected:
    void paintEvent(QPaintEvent *event) override;

private:
    Ui::Dialog_video_check *ui;
    QButtonGroup *buttonGroup;
    CustomProgressBar *progressBar[40*2];
    QLabel* label[40*2];
    int time_range_start;
    int time_range_stop;
    int time_stamp_latest = 0;
};

#endif // DIALOG_VIDEO_CHECK_H
