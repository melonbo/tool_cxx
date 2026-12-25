#include "QPlatform.h"
#include <QCoreApplication>
#include <QSqlDatabase>
#include <QSqlQuery>
#include <QSqlError>
#include <QDebug>
#include <QSettings>
#include <QCommandLineParser>
#include "client/common.h"
#include <QDir>
#include <vector>
#include <playback.h>
#include "Nalu.h"
#include <QTextCodec>
#include <QList>
#include "util.h"
#include <playback.h>
#include "streamBridge.h"
#include <QTimeZone>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include "common.h"
#include "yaml-cpp/yaml.h"
#include "client/streamBridge.h"
using namespace std;

char *table_client = "table_client";
char *table_server = "table_server";
char *table_record = "table_record";
QList <t_record_info> record_list;
t_ipc_info ipc_list[IPC_MAX];
int streamBridge::NetClientPortBase = 13000;
Config conf;


void GetAllFileFolder(QString dirPath, std::vector<QString> &folder, std::vector<QString> &files)
{
    QDir dir(dirPath);
    dir.setFilter(QDir::AllEntries);
    foreach(QFileInfo file_tmp, dir.entryInfoList())
    {
        if(file_tmp.fileName() == "." || file_tmp.fileName() == "..") continue;

        if(file_tmp.isDir())
        {
            folder.push_back(file_tmp.absoluteFilePath());
            GetAllFileFolder(file_tmp.absoluteFilePath(),  folder, files);
        }
        if(file_tmp.isFile())
        {
            if(file_tmp.absoluteFilePath().endsWith(".ts"))
            {
                files.push_back(file_tmp.absoluteFilePath());
                //printf("find video %s\n", file_tmp.absoluteFilePath().toLatin1().data());
            }
        }
    }
}

void getRecordInforFromFile(char* srcFile)
{
    bool ret;
    char dstFile[] = "/tmp/videoList.txt";
    ret = copyFile(srcFile, dstFile);
    if(!ret) return;

    ifstream file(dstFile);
    if(file.is_open()){
        record_list.clear();
        std::string line;
        while (std::getline(file, line)) {
            //std::cout << "Line: " << line << std::endl;
            std::vector<std::string> sections = split(line, ' ');
            if(sections.size() != 4) continue;

            t_record_info record_info;
            try{
                strcpy(record_info.file_name, sections[0].c_str());
                record_info.file_size = std::stoi(sections[1]);
                record_info.start_time = std::stoi(sections[2]);
                record_info.stop_time = std::stoi(sections[3]);
                record_info.channel = std::stoi(line.substr(41,2));

                record_list.push_back(record_info);
            }catch(const std::exception& e){
                std::cout << line << std::endl;
                std::cerr << "Standard exception caught: " << e.what() << std::endl;
            }
        }

        file.close();
    }
    printf("record list size %d\n", record_list.size());
    std::remove(dstFile);
}

void getRecordInforFromDisk()
{
    QString dirPath;
    char addr[128];

#ifdef ARCH_ARM
    dirPath = "/home/root/app/video/";
#else
    dirPath = "/mnt/hgfs/video/vms_test";
#endif

    QTime startTime = QTime::currentTime();
    printf("video save path is %s\n", dirPath.toLatin1().data());
    std::vector<QString> folder;
    std::vector<QString> files;
    GetAllFileFolder(dirPath, folder, files);
    QTime stopTime  = QTime::currentTime();
    printf("find video file use %ld ms\n", startTime.msecsTo(stopTime));

    t_record_info record_info;
    QDateTime date_time_start;
    PlayBack record;
    startTime = QTime::currentTime();

    foreach(QFileInfo file_tmp, files)
    {
        QString file_name = file_tmp.baseName();
         date_time_start = QDateTime::fromString(file_name.left(26).right(15), "yyyyMMdd-HHmmss").toTimeZone(QTimeZone(0));
        uint64_t date_time_start_seconds = date_time_start.toMSecsSinceEpoch()/1000;
        QString device_id = file_name.left(10).right(2);

        strcpy(record_info.file_name, file_tmp.absoluteFilePath().toLatin1().data());
        record_info.start_time = date_time_start_seconds;
        record_info.stop_time = file_tmp.lastModified().toTime_t();
        record_info.file_size = file_tmp.size();
        record_info.channel = device_id.toInt();
        //record.getRecordInfor(record_info.file_name, &record_info.duration, &record_info.offset);

        record_list.push_back(record_info);
    }

    stopTime  = QTime::currentTime();
    printf("record list size %d, info file use time %ld ms\n", record_list.size(), startTime.msecsTo(stopTime));

//    foreach (t_record_info info, record_list)
//    {
//        printf("%s, %d, %d, %d, %d\n", info.file_name, info.channel, info.start_time, info.stop_time, info.file_size);
//    }

}


void RedefineOutput()
{
    char logName[100]={0};
    int fd;
    time_t cur_time;
    struct tm *local_time;
    cur_time = time(NULL);
    local_time = localtime(&cur_time);

    sprintf(logName, "/tmp/media/disk/log/system/printf-vms-%04d%02d%02d.log", local_time->tm_year+1900, local_time->tm_mon+1, local_time->tm_mday);
    printf("log name is %s\n", logName);

    //system("find /tmp/media/disk/log/system/printf*log -mtime +5 -exec rm -rf {} \\;");


    if((fd=open(logName, O_WRONLY|O_CREAT|O_APPEND)))
    {
        dup2(fd, STDOUT_FILENO);
        dup2(fd, STDERR_FILENO);
        printf("\n\n\n%04d-%02d-%02d %02d:%02d:%02d \nstart vms printf message ...\n", local_time->tm_year+1900, local_time->tm_mon+1, local_time->tm_mday, local_time->tm_hour, local_time->tm_min, local_time->tm_sec);
    }
}

QString readIPFromConfig()
{
    QStringList list;
    list.append("/etc/sysconfig/network-scripts/ifcfg-eno1");
    list.append("/etc/sysconfig/network-scripts/ifcfg-enp2s0");

    for(int i=0; i<2; i++)
    {
        qDebug() << list[0];
        QSettings *settings = new QSettings(list[0], QSettings::IniFormat);
        QString IPADDR = settings->value("IPADDR").toString();
        if(IPADDR.startsWith("20.194"))
        {
            printf("ip out addr is %s\n", IPADDR.toLatin1().data());
            delete settings;
            return IPADDR;
        }
    }
    return "";
}

int getNumFromIPAddr(QString addr)//car number
{
    printf("get number from ip addr %s\n", addr.toLatin1().data());
    QStringList list = addr.split('.');
    int num = list[2].toInt();
    printf("train number is %d\n", num-100);
    return num-100;
}

void configParamatersByTrainNum(int train_num)
{
    printf("config paramater as train number %d\n", train_num);
    char str_num[10] = {0};
    sprintf(str_num, "%03d", train_num);

    conf.server_port = 5060;
    conf.local_port = 5060;
    conf.camera_count = 16;
    conf.register_protcal = 1;

    conf.server_sip_01 = "34020000002000000002";
    conf.server_ip_01 = "172.16.42.229";

    conf.server_sip_02 = "34020000002000000003";
    conf.server_ip_02 = "172.16.42.229";

    conf.server_sip_03 = "34020000002000000004";
    conf.server_ip_03 = "172.16.42.229";

    conf.password = "12345678";
    conf.sip_realm = "34020000";//943037

    conf.local_sip = "34020000002000000001";

#ifdef ARCH_ARM
    conf.local_ip_in = "172.16.43.61";
    conf.local_ip_out = "172.16.43.61";
#else
    conf.local_ip_in = "172.16.42.99";
    conf.local_ip_out = "172.16.42.99";
#endif

    conf.camera_ip[0] = "172.16.41.201";
    conf.camera_ip[1] = "172.16.41.202";
    conf.camera_ip[2] = "172.16.41.203";
    conf.camera_ip[3] = "172.16.41.204";
    conf.camera_ip[4] = "172.16.41.1";
    conf.camera_ip[5] = "172.16.41.23";
    conf.camera_ip[6] = "172.16.41.41";
    conf.camera_ip[7] = "172.16.41.43";
    conf.camera_ip[8] = "172.16.41.61";
    conf.camera_ip[9] = "172.16.41.63";
    conf.camera_ip[10] = "172.16.41.81";
    conf.camera_ip[11] = "172.16.41.83";
    conf.camera_ip[12] = "172.16.41.101";
    conf.camera_ip[13] = "172.16.41.103";
    conf.camera_ip[14] = "172.16.41.211";
    conf.camera_ip[15] = "172.16.41.212";

    conf.camera_sip[0] = std::string("34020000001320") + str_num + "201";
    conf.camera_sip[1] = std::string("34020000001320") + str_num + "202";
    conf.camera_sip[2] = std::string("34020000001320") + str_num + "203";
    conf.camera_sip[3] = std::string("34020000001320") + str_num + "204";
    conf.camera_sip[4] = std::string("34020000001320") + str_num + "001";
    conf.camera_sip[5] = std::string("34020000001320") + str_num + "023";
    conf.camera_sip[6] = std::string("34020000001320") + str_num + "041";
    conf.camera_sip[7] = std::string("34020000001320") + str_num + "043";
    conf.camera_sip[8] = std::string("34020000001320") + str_num + "061";
    conf.camera_sip[9] = std::string("34020000001320") + str_num + "063";
    conf.camera_sip[10] = std::string("34020000001320") + str_num + "081";
    conf.camera_sip[11] = std::string("34020000001320") + str_num + "083";
    conf.camera_sip[12] = std::string("34020000001320") + str_num + "101";
    conf.camera_sip[13] = std::string("34020000001320") + str_num + "103";
    conf.camera_sip[14] = std::string("34020000001320") + str_num + "211";
    conf.camera_sip[15] = std::string("34020000001320") + str_num + "212";
}

Config loadConfigIni(const char * config_path){
    Config conf ;
    QSettings *configIni = new QSettings(config_path, QSettings::IniFormat);
    host_device.train_num = configIni->value("SYS/TRAIN_NUM").toInt();
    host_device.room_num = configIni->value("SYS/ROOM_NUM").toInt();
    host_device.room_sum = configIni->value("SYS/ROOM_SUM").toInt();
    host_device.ipc_num = configIni->value("SYS/IPC_NUM").toInt();
    host_device.project_name = configIni->value("SYS/PROJECT").toString().toLatin1().data();

    conf.register_protcal = configIni->value("SIP/register_protocal").toInt();
    conf.server_port = configIni->value("SIP/server_port").toInt();
    conf.local_sip = configIni->value("SIP/local_sip").toString().toLatin1().data();

    conf.server_sip_01 = configIni->value("SIP/server_sip_01").toString().toLatin1().data();
    conf.server_ip_01 = configIni->value("SIP/server_ip_01").toString().toLatin1().data();
    conf.server_sip_02 = configIni->value("SIP/server_sip_02").toString().toLatin1().data();
    conf.server_ip_02 = configIni->value("SIP/server_ip_02").toString().toLatin1().data();
    conf.server_sip_03 = configIni->value("SIP/server_sip_03").toString().toLatin1().data();
    conf.server_ip_03 = configIni->value("SIP/server_ip_03").toString().toLatin1().data();

    conf.local_port = configIni->value("SIP/local_port").toInt();
    conf.password = configIni->value("SIP/password").toString().toLatin1().data();
    conf.sip_realm = configIni->value("SIP/sip_realm").toString().toLatin1().data();
    conf.camera_count = configIni->value("SYS/IPC_NUM").toInt();

    for(int i=0; i<conf.camera_count; i++)
    {
        conf.camera_ip[i] = configIni->value(QString("IPC-%1").arg(i+1,2,10,QLatin1Char('0'))+"/IP").toString().toLatin1().data();
        conf.camera_sip[i] = configIni->value(QString("IPC-%1").arg(i+1,2,10,QLatin1Char('0'))+"/sip_id").toString().toLatin1().data();
    }
    return conf;
}

Config loadConfigYml(const char * config_path){
    YAML::Node config_file;
    Config conf ;
    std::cout << "load config.yaml" << std::endl;
    try{
        config_file = YAML::LoadFile(config_path);
        }
    catch(YAML::BadFile &e){
        std::cout<<"read file error!"<<std::endl;
        return  conf;
       }

    try{
        conf.register_protcal = config_file["main"]["register_protocal"].as<int>();
        conf.server_port = config_file["main"]["server_port"].as<int>();
        conf.server_sip_01 = config_file["main"]["server_sip"].as<std::string>();
        conf.server_ip_01 = config_file["main"]["server_ip"].as<std::string>();
        conf.local_sip = config_file["main"]["local_sip"].as<std::string>();
        conf.local_ip_in = config_file["main"]["local_ip_in"].as<std::string>();
        conf.local_ip_out = config_file["main"]["local_ip_out"].as<std::string>();
        conf.local_port = config_file["main"]["local_port"].as<int>();
        conf.password = config_file["main"]["password"].as<std::string>();
        conf.sip_realm = config_file["main"]["sip_realm"].as<std::string>();
        conf.camera_count = config_file["main"]["camera_count"].as<int>();

        char name[20];
        for(int i=0; i<conf.camera_count; i++)
        {
            sprintf(name, "camera_ip_%02d", i+1);
            conf.camera_ip[i] = config_file["main"][name].as<std::string>();
            sprintf(name, "camera_sip_%02d", i+1);
            conf.camera_sip[i] = config_file["main"][name].as<std::string>();
        }
    }
    catch(YAML::TypedBadConversion<int> &e)
    {
        std::cout << "read node error!" << std::endl;
    }

    return conf;
}

void showConf()
{
    #define VNAME(name) (#name)

    printf("%-17s = %s\n", VNAME(conf.server_sip_01), conf.server_sip_01.data());
    printf("%-17s = %s\n", VNAME(conf.server_ip_01), conf.server_ip_01.data());
    printf("%-17s = %s\n", VNAME(conf.server_sip_02), conf.server_sip_02.data());
    printf("%-17s = %s\n", VNAME(conf.server_ip_02), conf.server_ip_02.data());
    printf("%-17s = %s\n", VNAME(conf.server_sip_03), conf.server_sip_03.data());
    printf("%-17s = %s\n", VNAME(conf.server_ip_03), conf.server_ip_03.data());
    printf("%-17s = %d\n", VNAME(conf.server_port), conf.server_port);
    printf("%-17s = %d\n", VNAME(conf.local_port), conf.local_port);
    printf("%-17s = %s\n", VNAME(conf.local_sip), conf.local_sip.data());
    printf("%-17s = %s\n", VNAME(conf.local_ip_in), conf.local_ip_in.data());
    printf("%-17s = %s\n", VNAME(conf.password), conf.password.data());
    printf("%-17s = %s\n", VNAME(conf.sip_realm), conf.sip_realm.data());
    printf("%-17s = %d\n", VNAME(conf.camera_count), conf.camera_count);

    for(int i=0; i<conf.camera_count; i++)
    {
        printf("carmera %02d/%d, ip %-13s, sip %20s\n", i+1, conf.camera_count, conf.camera_ip[i].c_str(), conf.camera_sip[i].c_str());
    }
}

void readIni(char* path)
{
    QSettings *configIni = new QSettings(path, QSettings::IniFormat);
    int train_num = configIni->value("SYS/TRAIN_NUM").toInt();
    int room_num = configIni->value("SYS/ROOM_NUM").toInt();
    int room_sum = configIni->value("SYS/ROOM_SUM").toInt();

    char project_name[10] = {0};
    strcpy(project_name, configIni->value("SYS/PROJECT").toString().toLatin1().data());
}

void loadCameraParamsFromConfig()
{
    for(int i=0; i<host_device.ipc_num; i++)
    {
        strcpy(ipc_list[i].DeviceID, conf.camera_sip[i].data());
        strcpy(ipc_list[i].IPAddress, conf.camera_ip[i].data());
    }
}

void configRoute()
{
    char str[128];
    sprintf(str, "route add -net %s netmask %s %s", "238.94.49.1", "255.255.255.255", "eth0");
    system(str);
}

void getDeviceIPAddr()
{
    char addr[20] = {0};
#ifdef ARCH_ARM
    get_local_ip("eth0", addr);
#else
    get_local_ip("ens33", addr);
#endif
    conf.local_ip_in = addr;
    conf.local_ip_out = addr;
}

int main(int argc, char *argv[])
{    
    if(argc != 4){
        printf("usage: app + ip + port + file \n");
        return -1;
    }


    streamBridge *bridge = new streamBridge();
    bridge->setCallTarget("33020000072120080101");
    bridge->setRecordName(argv[3]);
    bridge->setContact(argv[1],std::stoi(argv[2]));
    bridge->setInviteType(1,2);
    bridge->setLocalIP("172.16.43.21", 5070);
    bridge->setCallID("", "");
    bridge->setPause(false);
    bridge->setPlaybackTime(0, 10*60);
    bridge->start();
    while(1) sleep(1);
    //capICMP();
    QCoreApplication a(argc, argv);
    qDebug() << QCoreApplication::applicationDirPath();
    QCommandLineParser parser;

    memset(&host_device, 0, sizeof(host_device));

    readIni("/home/root/app/config.ini");
    parser.addOption({{"t", "test"}, ""});
    parser.addOption({{"c", "config"}, ""});
    parser.addOption({{"a", "key_a"}, ""});
    parser.process(a);
    if (!parser.isSet("t"))
    {
        RedefineOutput();
    }
    if(parser.isSet("a"))
    {
        host_device.key_a = 1;
    }

    conf = loadConfigIni("/home/root/app/config.ini");
    getDeviceIPAddr();
    showConf();


    //configRoute();
    std::thread([&]{while(1){getRecordInforFromFile("/home/root/app/videoList.txt");sleep(30);}}).detach();
    std::thread([]{capICMP();}).detach();

    loadCameraParamsFromConfig();

    QPlatform w;

    return a.exec();
}


