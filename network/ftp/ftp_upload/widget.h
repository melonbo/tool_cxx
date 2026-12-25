#ifndef WIDGET_H
#define WIDGET_H

#include <QWidget>
#include <QThread>
#include "ftplib.h"
#include <sys/stat.h>
#include <vector>
#include <fstream>
#include <iostream>
#include <sstream>

namespace Ui {
class Widget;
}

class FTP : public QThread
{
    Q_OBJECT
public:
    explicit FTP(QObject *parent = nullptr) : QThread(parent) {
    }
    void setParam(const char* ip, const char* path, const char* file);
    void startUpload(std::string ipaddr, std::string path, std::string file);

signals:
    void sig_append_log(QString log);
protected:
    void run();
private slots:

private:
    vector <std::string> m_ipaddrs;
    std::string m_ipaddr;
    std::string m_path;
    std::string m_file;
};

class Widget : public QWidget
{
    Q_OBJECT

public:
    explicit Widget(QWidget *parent = 0);
    ~Widget();

private slots:
    void on_pushButton_start_upload_clicked();
    void on_pushButton_exit_clicked();
    void on_append_log(QString log);
signals:

private:
    Ui::Widget *ui;
    QThread *downloadThread;
    FTP m_ftp;
};

#endif // WIDGET_H
