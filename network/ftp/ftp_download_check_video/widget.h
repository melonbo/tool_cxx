#ifndef WIDGET_H
#define WIDGET_H

#include <QWidget>
#include <QThread>
#include <QKeyEvent>
#include "ftplib.h"
#include <sys/stat.h>
#include <vector>
#include <fstream>
#include <iostream>
#include <sstream>
#include "CMulticastSocket.h"

namespace Ui {
class Widget;
}

class FTP : public QThread
{
    Q_OBJECT
public:
    explicit FTP(QObject *parent = nullptr) : QThread(parent) {
    }
    void setParam(const char* ip, const char* p, QStringList list){ipaddr = ip; remote_path_top = p; ipAddrList = list;}
    void startDownload();
    bool login(QString ip);
    void downloadVideoList();
    void downloadFromDevice(QString ip);
    void setDownloadVideoList(bool flag){download_videolist = flag;}

signals:
    void sig_append_log(QString log);
protected:
    void run();
private slots:

private:
    std::string ipaddr = "";
    std::string remote_path_top = "";
    char local_path_top[256] = {0};
    QStringList ipAddrList = QStringList();
    bool download_videolist = false;
    char log_buff[1024] = {0};
};

class Widget : public QWidget
{
    Q_OBJECT

public:
    explicit Widget(QWidget *parent = 0);
    ~Widget();

    void init_socket();
    void readProjectName();
    void setNVRIPAddr();
    void mergeFiles(const std::string& outputFileName, const std::initializer_list<std::string>& inputFiles);
    void get_latest_timestamp();

private slots:
    void on_pushButton_start_download_clicked();
    void on_append_log(QString log);
    void slot_get_clinet_addr(QString addr);

    void on_pushButton_start_download_videolist_clicked();

    void on_pushButton_video_check_clicked();

    void on_comboBox_currentTextChanged(const QString &arg1);

signals:
    void sig_append_log(QString log);

protected:
    void keyPressEvent(QKeyEvent *event);

private:
    Ui::Widget *ui;
    QThread *downloadThread;
    QString local_path_top;
    QString remote_path_top;
    QString ipaddr;
    FTP m_ftp;
    QStringList ipAddrList;
    CMulticastSocket *socket_recv;
    int channel_num;
    time_t latest_timestamp = 0;
};

#endif // WIDGET_H
