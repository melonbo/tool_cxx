#ifndef MAINWINDOW_H
#define MAINWINDOW_H

#include <QMainWindow>
#include <QString>
#include <QStringList>
#include <QThread>
#include <QSettings>

#include "videoparser.h"

namespace Ui {
class MainWindow;
}

class MainWindow : public QMainWindow
{
    Q_OBJECT

public:
    explicit MainWindow(QWidget *parent = nullptr);
    ~MainWindow();

    void findVideolistFiles();
    void parseVideolistFiles();

private slots:
    void on_pushButton_path_clicked();

    void on_pushButton_start_clicked();

    void onVideoFound(const VideoInfo &info);
    void onParsingStarted(const QString &filePath);
    void onParsingFinished(const QString &filePath, float* bps);
    void onSummarizeFinished(float* bps);
    void onSendMessage(const QString &message);

protected:
    void keyPressEvent(QKeyEvent *event) override;

private:
    Ui::MainWindow *ui;
    QString m_selectedPath;
    QStringList m_videolistFiles;
    QThread *m_workerThread;
    VideoParser *m_parser;
};

#endif // MAINWINDOW_H
