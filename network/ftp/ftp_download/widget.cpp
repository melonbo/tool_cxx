#include "widget.h"
#include "ui_widget.h"
#include <QDebug>
#include <errno.h>
#include <QDir>
#include <QDateTime>
#include <unistd.h>

Widget::Widget(QWidget *parent) :
    QWidget(parent),
    ui(new Ui::Widget)
{
    ui->setupUi(this);
    this->setWindowTitle("CMON&NVR LOG DOWNLOAD");
    this->setLayout(ui->verticalLayout);
    this->resize(800, 400);
    local_path_top = QDir::currentPath();
    connect(&m_ftp, SIGNAL(sig_append_log(QString)), this, SLOT(on_append_log(QString)));
    init_socket();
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

void FTP::downloadFromDevice(QString ip)
{
    int ret = 0;
    ftplib m_ftp;
    char tmp_file[] = "tmp.txt";
    char log_buff[1024];

    ipaddr = ip.toLatin1().data();

    chdir(local_path_top);
    std::string path_start = remote_path_top;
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

    ret = mkdir(ipaddr.c_str());
    if(ret != 0){
        sprintf(log_buff, "%s: mkdir %s failed, %d", ipaddr.c_str(), ipaddr.c_str(), errno);
        emit sig_append_log(log_buff);
    }
    else{
        sprintf(log_buff, "%s: mkdir %s success", ipaddr.c_str(), ipaddr.c_str());
        //emit sig_append_log(log_buff);
    }

    ret = chdir(ipaddr.c_str());
    if(ret != 0){
        sprintf(log_buff, "%s: chdir %s failed, %d", ipaddr.c_str(), ipaddr.c_str(), errno);
        emit sig_append_log(log_buff);
    }
    else{
        sprintf(log_buff, "%s: chdir %s success", ipaddr.c_str(), ipaddr.c_str());
        //emit sig_append_log(log_buff);
    }

    m_ftp.Chdir("/dev/shm");
    ret = m_ftp.Nlst(tmp_file, "/dev/shm");
    if(ret == 1){
        vector <std::string> lines = readFile(tmp_file);
        for(std::vector<std::string>::iterator it=lines.begin(); it!=lines.end(); ++it){
            if((*it).find("172.16.43")!=std::string::npos || (*it).find("videoList")!=std::string::npos)
            {
                if(access((*it).c_str(), F_OK) == -1)
                {
                    sprintf(log_buff, "%s: download %s", ipaddr.c_str(), (*it).c_str());
                    emit sig_append_log(log_buff);
                    ret = m_ftp.Get(it->c_str(), it->c_str(), ftplib::transfermode::image);
                    if(ret != 1){
                        sprintf(log_buff, "%s: download failed %s, errno=%d", ipaddr.c_str(), (*it).c_str(), errno);
                        emit sig_append_log(log_buff);
                    }
                }
                else
                {
                    sprintf(log_buff, "%s: %s exist, do not download", ipaddr.c_str(), (*it).c_str());
                    emit sig_append_log(log_buff);
                }
            }
        }
    }
    remove(tmp_file);

    vector <std::string> dirs;
    vector <std::string> files;
    std::string dir;

    dirs.push_back(path_start);
    while(dirs.size())
    {
        dir = dirs.front();
        dirs.erase(dirs.begin());
        sprintf(log_buff, "%s: process directory %s", ipaddr.c_str(), dir.c_str());
        //emit sig_append_log(log_buff);

        ret = m_ftp.Nlst(tmp_file, dir.c_str());
        if(ret != 1){
            sprintf(log_buff, "%s: list %s failed %d", ipaddr.c_str(), dir.c_str(), errno);
            emit sig_append_log(log_buff);
        }
        else{
            //sprintf(log_buff, "%s: list %s success", ipaddr.c_str(), dir.c_str());
            //emit sig_append_log(log_buff);
            vector <std::string> lines = readFile(tmp_file);
            for(std::vector<std::string>::iterator it=lines.begin(); it!=lines.end(); ++it){
                if((*it).find('.') != std::string::npos){
                    files.push_back(dir + '/' + *it);
                    sprintf(log_buff, "%s: find a file %s/%s", ipaddr.c_str(), dir.c_str(), (*it).c_str());
                    //emit sig_append_log(log_buff);
                }else{
                    dirs.push_back(dir + '/' + *it);
                    sprintf(log_buff, "%s: find a directory %s/%s", ipaddr.c_str(), dir.c_str(), (*it).c_str());
                    //emit sig_append_log(log_buff);
                }
            }
        }
    }

    std::string path_current;
    for(std::vector<std::string>::iterator it=files.begin(); it!=files.end(); ++it){
        chdir(local_path_top);
        chdir(ipaddr.c_str());

        int pos = (*it).rfind('/');
        if(pos == std::string::npos) continue;
        std::string path = (*it).substr(0, pos);
        std::string name = (*it).substr(pos + 1);

        if(name.find("data")!=std::string::npos){
            continue;
        }

        //创建本地路径
        std::string path_sub = path.substr(remote_path_top.length());
        if(*path_sub.begin() == '/')
            path_sub = path_sub.substr(1, path_sub.length());


        if(access(path_sub.c_str(), F_OK) == -1)
        {
            if(mkdir(path_sub.c_str()) == -1)
                printf("mdkir %s failed\n", path_sub.c_str());
        }

        chdir(path_sub.c_str());


        if(path_current != path){
            path_current = path;

            ret = m_ftp.Chdir(path.c_str());
            if(ret != 1)
            {
                sprintf(log_buff, "%s: chdir %s failed %d", ipaddr.c_str(), path.c_str(), errno);
                emit sig_append_log(log_buff);
                continue;
            }
            else
            {
                sprintf(log_buff, "%s: chdir %s success", ipaddr.c_str(), path.c_str());
                //emit sig_append_log(log_buff);
            }
        }

        if(access(name.c_str(), F_OK) == -1)
        {
            sprintf(log_buff, "%s: download %s", ipaddr.c_str(), (*it).c_str());
            emit sig_append_log(log_buff);
            ret = m_ftp.Get(name.c_str(), name.c_str(), ftplib::transfermode::image);
            if(ret != 1)
            {
                sprintf(log_buff, "%s: download failed %s, errno=%d", ipaddr.c_str(), (*it).c_str(), errno);
                emit sig_append_log(log_buff);

                ret = m_ftp.Quit();
                if(ret != 1)
                {
                    sprintf(log_buff, "%s: quit failed %d", ipaddr.c_str(), errno);
                    emit sig_append_log(log_buff);
                }
            }
            else
            {
                sprintf(log_buff, "%s: download success, %s", ipaddr.c_str(), (*it).c_str());
                //emit sig_append_log(log_buff);
            }
        }
        else
        {
            sprintf(log_buff, "%s: %s exist, do not download", ipaddr.c_str(), (*it).c_str());
            emit sig_append_log(log_buff);
        }



    }

    ret = m_ftp.Quit();
    if(ret != 1)
    {
        sprintf(log_buff, "%s: quit failed %d", ipaddr.c_str(), ret);
        emit sig_append_log(log_buff);
    }

     sprintf(log_buff, "%s: download finished\n", ipaddr.c_str());
     emit sig_append_log(log_buff);

     chdir(local_path_top);
     chdir(ipaddr.c_str());
     remove(tmp_file);
     chdir(local_path_top);
}

void FTP::startDownload()
{
    getcwd(local_path_top, sizeof(local_path_top));
    printf("local_path_top %s\n", local_path_top);

    for(QString& it : ipAddrList){
        downloadFromDevice(it);
    }

}

void Widget::on_pushButton_start_download_clicked()
{
    ipaddr = ui->lineEdit_ftp_addr->text();
    remote_path_top = ui->lineEdit_download_path->text();

    QStringList ip_list = ui->lineEdit_ftp_addr->text().split(' ');
    m_ftp.setParam(ipaddr.toLatin1().data(), remote_path_top.toLatin1().data(), ip_list);

    m_ftp.start();
}

void FTP::run()
{
    startDownload();
}

void Widget::on_append_log(QString log)
{
    ui->textBrowser->append(log);
}

void Widget::init_socket()
{
    socket_recv = new CMulticastSocket;
    socket_recv->setSendAddr("239.192.0.1", 9001);
    socket_recv->setReceiveAddr("239.192.0.11", 9001);
    socket_recv->initSocket();
    connect(socket_recv, SIGNAL(sigClientAddr(QString)), this, SLOT(slot_get_clinet_addr(QString)));
}

void Widget::slot_get_clinet_addr(QString addr)
{
    if(!ipAddrList.contains(addr))
    {
        ipAddrList.append(addr);
        qDebug() << "receive ip addr" << addr;
    }
}

void Widget::keyPressEvent(QKeyEvent *event){
   switch(event->key()){
     case Qt::Key_Escape:
       this->close();
       break;
    default:
       QWidget::keyPressEvent(event);
   }
}

void Widget::on_checkBox_ip_all_stateChanged(int state)
{
    if (state == Qt::Checked) {
        ui->lineEdit_ftp_addr->clear();
        ui->lineEdit_ftp_addr->insert(ipAddrList.join(' '));
    } else {
        ui->lineEdit_ftp_addr->setText("172.16.43.21");
    }
}
