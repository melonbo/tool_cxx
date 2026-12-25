#include "widget.h"
#include "ui_widget.h"
#include <QDebug>
#include <errno.h>
#include <QDir>
#include <QDateTime>

std::vector<std::string> split(const std::string& str, char delimiter) {
    std::vector<std::string> tokens;
    std::stringstream ss(str);
    std::string token;

    while (std::getline(ss, token, delimiter)) {
        tokens.push_back(token);
    }

    return tokens;
}

Widget::Widget(QWidget *parent) :
    QWidget(parent),
    ui(new Ui::Widget)
{
    ui->setupUi(this);
    this->setWindowTitle("FTP UPLOAD");
    this->setLayout(ui->verticalLayout);
    qDebug() << QDir::currentPath();
    connect(&m_ftp, SIGNAL(sig_append_log(QString)), this, SLOT(on_append_log(QString)));
}

Widget::~Widget()
{
    delete ui;
}

vector <std::string> readFile(const std::string& filePath) {
    std::ifstream file(filePath);
    std::vector<std::string> lines;

    if (file.is_open()) {
        std::string line;
        while (std::getline(file, line)) {
            lines.push_back(line);
        }
        file.close();
    } else {
        printf("open file %s failed\n", filePath.c_str());
    }
    return lines;
}

std::string getFileName(const std::string& path) {
    std::stringstream ss(path);
    std::string fileName;

    while (std::getline(ss, fileName, '/')) {
    }

    return fileName;
}

void FTP::startUpload(std::string ipaddr, std::string path, std::string file)
{
    int ret = 0;
    ftplib m_ftp;
    char tmp_file[] = "tmp.txt";
    char log_buff[1024];

    std::string path_start = path;
    while(path_start.back() == '/'){
        path_start.pop_back();
    }

    sprintf(log_buff, "%s: start connect", ipaddr.c_str());
    emit sig_append_log(log_buff);

    ret = m_ftp.Connect(ipaddr.c_str());
    if(ret != 1){
        sprintf(log_buff, "%s: connect failed, %d", ipaddr.c_str(), errno);
        emit sig_append_log(log_buff);
        return;
    }
    else{
        sprintf(log_buff, "%s: connect success", ipaddr.c_str());
        emit sig_append_log(log_buff);
    }

    ret = m_ftp.Login("root", "12345");
    if(ret != 1){
        sprintf(log_buff, "%s: login failed %d", ipaddr.c_str(), ret);
        emit sig_append_log(log_buff);
        ret = m_ftp.Quit();
        if(ret != 1){
            sprintf(log_buff, "%s: quit failed %d", ipaddr.c_str(), ret);
            emit sig_append_log(log_buff);
            m_ftp.Quit();
            return;
        }
    }
    else {
        sprintf(log_buff, "%s: login success", ipaddr.c_str());
        emit sig_append_log(log_buff);
    }

    ret = chdir(ipaddr.c_str());
    if(ret != 0){
        sprintf(log_buff, "%s: chdir %s failed, %d", ipaddr.c_str(), path.c_str(), errno);
        emit sig_append_log(log_buff);
    }
    else{
        sprintf(log_buff, "%s: chdir %s success", ipaddr.c_str(), path.c_str());
        emit sig_append_log(log_buff);
    }

    ret = m_ftp.Put(file.c_str(), file.c_str(), ftplib::image);
    if(ret != 0){
        sprintf(log_buff, "%s: upload %s failed, %d", ipaddr.c_str(), ipaddr.c_str(), errno);
        emit sig_append_log(log_buff);
    }
    else{
        sprintf(log_buff, "%s: upload %s success", ipaddr.c_str(), ipaddr.c_str());
        emit sig_append_log(log_buff);
    }

    ret = m_ftp.Quit();
    if(ret != 1)
    {
        sprintf(log_buff, "%s: quit failed %d", ipaddr.c_str(), ret);
        emit sig_append_log(log_buff);
    }

     sprintf(log_buff, "%s: upload finished", ipaddr.c_str());
     emit sig_append_log(log_buff);

     remove(tmp_file);
     chdir("../");
}

void Widget::on_pushButton_start_upload_clicked()
{
    m_ftp.setParam(ui->lineEdit_ftp_addr->text().toLatin1().data(),
                   ui->lineEdit_upload_path->text().toLatin1().data(),
                   ui->lineEdit_local_file->text().toLatin1().data());

    m_ftp.start();
}

void Widget::on_pushButton_exit_clicked()
{
    exit(0);
}

void FTP::run()
{
    for(vector<std::string>::iterator it=m_ipaddrs.begin(); it!=m_ipaddrs.end(); ++it){
        startUpload((*it), m_path, m_file);
    }

}

void Widget::on_append_log(QString log)
{
    ui->textBrowser->append(log);
}

void FTP::setParam(const char* ip, const char* path, const char* file)
{
    m_ipaddr = ip;
    m_path = path;
    m_file = file;

    m_ipaddrs = split(m_ipaddr, '/');
    for(std::vector<std::string>::iterator it=m_ipaddrs.begin(); it!=m_ipaddrs.end(); ++it){
        std::cout << *it << std::endl;
    }
}

