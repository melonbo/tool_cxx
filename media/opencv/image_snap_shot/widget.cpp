#include "widget.h"
#include "ui_widget.h"
#include <QFileDialog>
#include <QMessageBox>
#include <QDateTime>
#include <QKeyEvent>
#include <QInputDialog>
#include <opencv2/highgui/highgui.hpp>

Widget::Widget(QWidget *parent) :
    QWidget(parent),
    ui(new Ui::Widget),
    timer(new QTimer(this)),
    isPlaying(false)
{
    ui->setupUi(this);

    connect(timer, SIGNAL(timeout()), this, SLOT(updateFrame()));

    connect(ui->actionOpen_File, SIGNAL(triggered()), this, SLOT(onOpenFile()));
    connect(ui->actionOpen_RTSP, SIGNAL(triggered()), this, SLOT(onOpenRTSP()));
    connect(ui->actionPlay, SIGNAL(triggered()), this, SLOT(onPlay()));
    connect(ui->actionPause, SIGNAL(triggered()), this, SLOT(onPause()));
    connect(ui->actionStop, SIGNAL(triggered()), this, SLOT(onStop()));
}

Widget::~Widget()
{
    if (cap.isOpened()) {
        cap.release();
    }
    delete ui;
}

void Widget::keyPressEvent(QKeyEvent *event)
{
    if (event->key() == Qt::Key_Space) {
        if (isPlaying) {
            onPause();
        } else {
            onPlay();
        }
    } else if (event->key() == Qt::Key_S) {
        snapShot();
    } else if (event->key() == Qt::Key_Escape) {
        onStop();
    }
}

void Widget::onOpenFile()
{
    QString path = QFileDialog::getOpenFileName(this, tr("Open Video File"), "",
                                                tr("Video Files (*.mp4 *.avi *.mkv *.mov *.flv)"));
    if (!path.isEmpty()) {
        videoPath = path;
        openVideo(path);
    }
}

void Widget::onOpenRTSP()
{
    QString url = QInputDialog::getText(this, tr("Open RTSP Stream"),
                                        tr("Enter RTSP URL:"), QLineEdit::Normal,
                                        "rtsp://admin:password@192.168.1.1:554");
    if (!url.isEmpty()) {
        rtspUrl = url;
        openVideo(url);
    }
}

void Widget::openVideo(const QString &path)
{
    if (cap.isOpened()) {
        cap.release();
    }

    cap.open(path.toStdString());

    if (!cap.isOpened()) {
        QMessageBox::warning(this, tr("Error"), tr("Failed to open video: ") + path);
        return;
    }

    double fps = cap.get(cv::CAP_PROP_FPS);
    if (fps > 0) {
        timer->setInterval(1000 / fps);
    } else {
        timer->setInterval(33);
    }

    ui->statusBar->showMessage(tr("Video opened: ") + path);
    isPlaying = false;
}

void Widget::onPlay()
{
    if (!cap.isOpened()) {
        QMessageBox::warning(this, tr("Error"), tr("No video opened"));
        return;
    }

    if (!isPlaying) {
        timer->start();
        isPlaying = true;
        ui->statusBar->showMessage(tr("Playing... (Press S to snapshot, Space to pause)"));
    }
}

void Widget::onPause()
{
    if (isPlaying) {
        timer->stop();
        isPlaying = false;
        ui->statusBar->showMessage(tr("Paused (Press Space to resume)"));
    }
}

void Widget::onStop()
{
    timer->stop();
    isPlaying = false;
    ui->label->clear();

    if (cap.isOpened()) {
        cap.release();
    }

    ui->statusBar->showMessage(tr("Stopped"));
}

void Widget::updateFrame()
{
    if (!cap.read(currentFrame)) {
        timer->stop();
        isPlaying = false;
        ui->statusBar->showMessage(tr("Video ended"));
        return;
    }

    cv::cvtColor(currentFrame, currentFrame, cv::COLOR_BGR2RGB);
    QImage image(currentFrame.data, currentFrame.cols, currentFrame.rows,
                 currentFrame.step, QImage::Format_RGB888);

    ui->label->setPixmap(QPixmap::fromImage(image).scaled(ui->label->size(),
                                                           Qt::KeepAspectRatio,
                                                           Qt::SmoothTransformation));
}

void Widget::snapShot()
{
    if (currentFrame.empty()) {
        QMessageBox::warning(this, tr("Error"), tr("No frame to snapshot"));
        return;
    }

    QString timestamp = QDateTime::currentDateTime().toString("yyyyMMdd_HHmmss");
    QString fileName = QString("snapshot_%1.jpg").arg(timestamp);
    QString savePath = QFileDialog::getSaveFileName(this, tr("Save Snapshot"), fileName,
                                                    tr("JPEG Files (*.jpg)"));

    if (!savePath.isEmpty()) {
        cv::imwrite(savePath.toStdString(), currentFrame);
        ui->statusBar->showMessage(tr("Snapshot saved: ") + savePath);
    }
}
