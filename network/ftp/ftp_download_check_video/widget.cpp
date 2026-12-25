#include "widget.h"
#include "ui_widget.h"
#include <QDebug>
#include <errno.h>
#include <QDir>
#include <QDateTime>
#include <unistd.h>
#include <QSettings>
#include <videobar.h>
#include <time.h>
#include <ctime>
#include <vector>
#include <regex>
#include <util.h>

using namespace std;

extern char channelName_CD1[30][10];
extern char channelName_BJ6[22][10];
extern char channelName_BJ15[18][10];
extern char channelName_TJ2[32][10];
extern char channelName_SY3[32][10];
extern char channelName_NB8[38][10];

char (*channelName)[10];

Widget::Widget(QWidget *parent) :
    QWidget(parent),
    ui(new Ui::Widget)
{
    ui->setupUi(this);
    this->setWindowTitle("CMON&NVR LOG DOWNLOAD");
    this->setLayout(ui->verticalLayout);
    this->resize(800, 600);
    local_path_top = QDir::currentPath();
    connect(&m_ftp, SIGNAL(sig_append_log(QString)), this, SLOT(on_append_log(QString)));
    connect(this, SIGNAL(sig_append_log(QString)), this, SLOT(on_append_log(QString)));
    init_socket();
    readProjectName();
    setNVRIPAddr();

    //mergeFiles("zhu.txt", {"videolist/172.16.43.1", "videolist/172.16.43.21", "videolist/172.16.43.61", "videolist/172.16.43.101"});
    //mergeFiles("bei.txt", {"videolist/172.16.43.221", "videolist/172.16.43.41", "videolist/172.16.43.81", "videolist/172.16.43.121"});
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

bool FTP::login(QString ip)
{
    emit sig_append_log(QString("%1: start connect").arg(ip.toStdString()));

    ret = m_ftp.Connect(ip.toStdString().c_str());
    if(ret != 1){
        emit sig_append_log(QString("%1: connect failed, %2").arg(ip.toStdString()).arg(errno));
        return false;
    }
    else{
        emit sig_append_log(QString("%1: connect success").arg(ip.toStdString()));
    }

    ret = m_ftp.Login("root", "12345");
    if(ret != 1){
        emit sig_append_log(QString("%1: login failed %2").arg(ipaddr.c_str()).arg(ret));
        ret = m_ftp.Quit();
        if(ret != 1){
            emit sig_append_log(QString("%1: quit failed %2").arg(ipaddr.c_str()).arg(ret));
            m_ftp.Quit();
            return false;
        }
    }
    else {
        emit sig_append_log(QString("%1: login success").arg(ip.toStdString()));
    }

    return true;
}

void FTP::downloadVideoList()
{
    if(download_videolist)
    {
        if (access("videolist", F_OK) != 0){
            ret = mkdir("videolist");
            if(ret != 0){
                emit sig_append_log(QString("%1: mkdir videolist failed, %2").arg(ipaddr.c_str()).arg(errno));
            }
            else{
                emit sig_append_log(QString("%1: mkdir videolist success").arg(ipaddr.c_str()));
            }
        }

        ret = chdir("videolist");
        if(ret != 0){
            emit sig_append_log(QString("%1: chdir videolist failed, %2").arg(ipaddr.c_str()).arg(errno));
        }
        else{
            emit sig_append_log(QString("%1: chdir videolist success").arg(ipaddr.c_str()));
        }
    }
    else
    {
        ret = mkdir(ipaddr.c_str());
        if(ret != 0){
            emit sig_append_log(QString("%1: mkdir %2 failed, %3").arg(ipaddr.c_str()).arg(ipaddr.c_str()).arg(errno));
        }
        else{
            //emit sig_append_log(QString("%1: mkdir %2 success").arg(ipaddr.c_str()).arg(ipaddr.c_str()));
        }

        ret = chdir(ipaddr.c_str());
        if(ret != 0){
            sprintf(log_buff, "%s: chdir %s failed, %d", ipaddr.c_str(), ipaddr.c_str(), errno);
            emit sig_append_log(QString("%1: chdir %2 failed, %3").arg(ipaddr.c_str()).arg(ipaddr.c_str()).arg(errno));
        }
        else{
            //emit sig_append_log(QString("%1: chdir %2 success").arg(ipaddr.c_str()).arg(ipaddr.c_str()));
        }
    }

}

void FTP::downloadFromDevice(QString ip)
{
    emit sig_append_log(QString("downloadFromDevice"));
    if(download_videolist){
        if(ip.startsWith("172.16.42")){
            return;
        }
    }

    int ret = 0;
    ftplib m_ftp;
    char tmp_file[] = "tmp.txt";
    

    ipaddr = ip.toLatin1().data();

    chdir(local_path_top);
    std::string path_start = remote_path_top;
    while(path_start.back() == '/'){
        path_start.pop_back();
    }

    login(ip);

    if(!login(ip)){
        return;
    }


    const char *videoListPath = "/dev/shm/";

    m_ftp.Chdir(videoListPath);
    ret = m_ftp.Nlst(tmp_file, videoListPath);
    if(ret == 1){
        vector <std::string> lines = readFile(tmp_file);
        for(std::vector<std::string>::iterator it=lines.begin(); it!=lines.end(); ++it){
            if((*it).find("172.16.43")!=std::string::npos || (*it).find("videoList")!=std::string::npos)
            {
                if(access((*it).c_str(), F_OK) == 1)
                {
                    remove((*it).c_str());
                }

                emit sig_append_log(QString("%1: download %2").arg(ipaddr.c_str()).arg((*it).c_str()));
                ret = m_ftp.Get(it->c_str(), it->c_str(), ftplib::transfermode::image);
                if(ret != 1){
                    emit sig_append_log(QString("%1: download failed %2, errno=%3").arg(ipaddr.c_str()).arg((*it).c_str()).arg(errno));
                }else{
                    emit sig_append_log(QString("%1: download videolist success").arg(ipaddr.c_str()));
                    if(download_videolist)
                    {
                        remove(ipaddr.c_str());
                        rename((*it).c_str(), ipaddr.c_str());
                    }
                }
            }
        }
    }
    remove(tmp_file);

    emit sig_append_log("download video list finished");

    if(download_videolist){
        return;
    }

    emit sig_append_log("start download logs");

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
    m_ftp.setDownloadVideoList(false);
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

void Widget::mergeFiles(const std::string& outputFileName, const std::initializer_list<std::string>& inputFiles)
{
    remove(outputFileName.c_str());
    std::ofstream outFile(outputFileName);
    if (!outFile.is_open()) {
        printf("mergeFiles open file %s failed %d\n", outputFileName.c_str(), errno);
        return;
    }

    QString currentPath = QDir::currentPath();
    qDebug() << "Current working directory:" << currentPath;

    // 遍历需要合并的文件列表
    for (const std::string& inputFile : inputFiles) {
        std::ifstream inFile(inputFile);

        if (!inFile.is_open()) {
            printf("mergeFiles open file %s failed %d\n", inputFile.c_str(), errno);
            continue;
        }
        printf("open success: %s\n", inputFile.c_str());

        // /home/root/app/video/disk1/081/20250214/34/NB8-821-34-20250214-204000.ts 166067544 1739565600 1739566200
        // 逐行将源文件内容写入目标文件
        std::string line;
        while (std::getline(inFile, line)) {
            string line_tmp = line;
            if(line.find(".ts") != std::string::npos){
                int channel = std::stoi(line.substr(40,2));
                int size = 0;
                int time_start = 0;
                int time_stop = 0;

                std::string part;
                int spaceCount = 0;

                // 遍历字符串按空格分隔
                size_t pos = 0;
                while ((pos = line.find(' ')) != std::string::npos) {
                    part = line.substr(0, pos);  // 提取第一个单词
                    line.erase(0, pos + 1);      // 删除已经提取的部分
                    spaceCount++;

                    if (spaceCount == 1) {  // 获取第二个单词
                        std::string str = line.substr(0, line.find(' '));
                        size = std::stoi(str);
                    }

                    if (spaceCount == 2) {  // 获取第二个单词
                        std::string str = line.substr(0, line.find(' '));
                        time_start = std::stoi(str);
                    }

                    if (spaceCount == 3) {  // 获取第二个单词
                        std::string str = line.substr(0, line.find(' '));
                        time_stop = std::stoi(str);
                    }
                }

                FILE_PROPERTY file_info;
                file_info.size = size;
                file_info.start = time_start;
                file_info.stop = time_stop;
                file_info.name = line_tmp;

                if(outputFileName=="zhu.txt"){
                    recordFiles_zhu[channel].push_back(file_info);
                }
                else {
                    recordFiles_bei[channel].push_back(file_info);
                }
            }

            outFile << line_tmp << '\n';
            //std::cout << line_tmp << std::endl;
        }

        // 关闭源文件
        inFile.close();
    }

    // 关闭目标文件
    outFile.close();
}


void Widget::on_pushButton_start_download_videolist_clicked()
{
    ipaddr = ui->lineEdit_ftp_addr->text();
    remote_path_top = ui->lineEdit_download_path->text();

    QStringList ip_list = ui->lineEdit_ftp_addr->text().split(' ');
    m_ftp.setParam(ipaddr.toLatin1().data(), remote_path_top.toLatin1().data(), ip_list);
    m_ftp.setDownloadVideoList(true);
    m_ftp.start();
}

void Widget::on_pushButton_video_check_clicked()
{
    emit sig_append_log("merge video list start");
    if(ui->comboBox->currentText() == "TJ2")
    {
        mergeFiles("zhu.txt", {"videolist/172.16.43.1", "videolist/172.16.43.81"});
        mergeFiles("bei.txt", {"videolist/172.16.43.61", "videolist/172.16.43.221"});
    }
    else
    {
        mergeFiles("zhu.txt", {"videolist/172.16.43.1", "videolist/172.16.43.21", "videolist/172.16.43.61", "videolist/172.16.43.101"});
        mergeFiles("bei.txt", {"videolist/172.16.43.221", "videolist/172.16.43.41", "videolist/172.16.43.81", "videolist/172.16.43.121"});
    }

    emit sig_append_log("merge video list finished");

    QString project_name = ui->comboBox->currentText();
    if(project_name=="CD1" || project_name=="CD2"){
        channel_num = 30;
        channelName = channelName_CD1;
    }
    else if(project_name == "BJ6"){
        channel_num = 22;
        channelName = channelName_BJ6;
    }
    else if(project_name == "BJ15"){
        channelName = channelName_BJ15;
        channel_num = 18;
    }
    else if(project_name == "TJ2"){
        channel_num = 32;
        channelName = channelName_TJ2;
    }
    else if(project_name == "SY3"){
        channel_num = 32;
        channelName = channelName_SY3;
    }
    else if(project_name == "NB8"){
        channel_num = 38;
        channelName = channelName_NB8;
    }

    // 获取当前日期
    QDate currentDate = QDate::currentDate();
    qDebug() << "当前日期:" << currentDate;
    emit sig_append_log(QString("当前日期:") + currentDate.toString(Qt::ISODate));

    // 获取年份和月份
    int year = currentDate.year();
    int month = currentDate.month();
    int day = currentDate.day();

    get_latest_timestamp();
    if(latest_timestamp != 0){
        struct tm* timeStruct = localtime(&latest_timestamp);
        year = timeStruct->tm_year+1900;
        month = timeStruct->tm_mon+1;
        day = timeStruct->tm_mday;
    }

    emit sig_append_log("start draw");

    VideoBar *bar = new VideoBar();
    bar->setProjectNameLen(ui->comboBox->currentText().length());
    bar->feedSandBox(channel_num, year, month, day);
    bar->show();
}

void Widget::readProjectName()
{
    if (!QFile::exists("set.ini")) {
        qDebug() << "INI file does not exist!";
        return;
    }

    QSettings settings("set.ini", QSettings::IniFormat);
    QString project = settings.value("SYS/PROJECT", "").toString();

    if(project.isEmpty()){
        qDebug() << "PROJECT key not found!";
        return;
    }

    int itemCount = ui->comboBox->count();  // 获取项数

    // 遍历所有项
    for (int i = 0; i < itemCount; ++i) {
        if (ui->comboBox->itemText(i).compare(project)==0) {  // 判断是否匹配
            ui->comboBox->setCurrentIndex(i);  // 设置为该项
        }
    }
}

void Widget::setNVRIPAddr()
{
    QString project_name = ui->comboBox->currentText();
    if(project_name=="CD1" || project_name=="CD2"){
        ui->lineEdit_ftp_addr->setText("172.16.42.1 172.16.42.121 172.16.43.1 172.16.43.21 172.16.43.41 172.16.43.61 172.16.43.81 172.16.43.101 172.16.43.121 172.16.43.221");
    }
    else if(project_name == "BJ6"){
        ui->lineEdit_ftp_addr->setText("172.16.42.1 172.16.42.121 172.16.43.21 172.16.43.41 172.16.43.61 172.16.43.81 172.16.43.101 172.16.43.121 172.16.43.141 172.16.43.161");
    }
    else if(project_name == "BJ15"){
        ui->lineEdit_ftp_addr->setText("172.16.42.1 172.16.42.121 172.16.43.21 172.16.43.41 172.16.43.61 172.16.43.81 172.16.43.101 172.16.43.121");
    }
    else if(project_name == "TJ2"){
        ui->lineEdit_ftp_addr->setText("172.16.42.1 172.16.42.121 172.16.43.1 172.16.43.61 172.16.43.81 172.16.43.121");
    }
    else if(project_name == "SY3"){
        ui->lineEdit_ftp_addr->setText("172.16.42.1 172.16.42.121 172.16.43.21 172.16.43.41 172.16.43.61 172.16.43.81 172.16.43.101 172.16.43.121");
    }
    else if(project_name == "NB8"){
        ui->lineEdit_ftp_addr->setText("172.16.43.21 172.16.43.41 172.16.43.61 172.16.43.81 172.16.43.101 172.16.43.121");
    }
}

void Widget::on_comboBox_currentTextChanged(const QString &string)
{
    QSettings settings("set.ini", QSettings::IniFormat);
    settings.setValue("SYS/PROJECT", string);
    qDebug() << "create PROJECT key" << string;
    setNVRIPAddr();
}

void Widget::get_latest_timestamp()
{
    QFile file("zhu.txt");
    if (!file.open(QIODevice::ReadOnly | QIODevice::Text)) {
        qDebug() << "无法打开文件:" << file.errorString();
        return;
    }

    QTextStream in(&file);  // 读取流
    while (!in.atEnd()) {
        QString line = in.readLine();  // 读取一行
        QStringList parts = line.split(" ");

        if(!parts[0].endsWith("ts"))
            continue;
// /home/root/app/video/disk1/081/20250214/34/NB8-821-34-20250214-204000.ts 166067544 1739565600 1739566200
        if (parts.size() == 4) {
            int channel = parts[0].mid(51,2).toInt();
            int time_start = parts[2].toInt();
            int time_stop = parts[3].toInt();

            if(latest_timestamp < time_start)
                latest_timestamp = time_start;
        }
        else {
            qDebug() << line;
        }
    }

    file.close();  // 关闭文件
}
