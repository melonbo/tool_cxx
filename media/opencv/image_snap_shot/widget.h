#ifndef WIDGET_H
#define WIDGET_H

#include <QWidget>
#include <QTimer>
#include <opencv2/opencv.hpp>

namespace Ui {
class Widget;
}

class Widget : public QWidget
{
    Q_OBJECT

public:
    explicit Widget(QWidget *parent = nullptr);
    ~Widget();

protected:
    void keyPressEvent(QKeyEvent *event) override;

private slots:
    void onOpenFile();
    void onOpenRTSP();
    void onPlay();
    void onPause();
    void onStop();
    void updateFrame();

private:
    Ui::Widget *ui;
    cv::VideoCapture cap;
    QTimer *timer;
    cv::Mat currentFrame;
    bool isPlaying;
    QString rtspUrl;
    QString videoPath;

    void openVideo(const QString &path);
    void snapShot();
};

#endif // WIDGET_H
