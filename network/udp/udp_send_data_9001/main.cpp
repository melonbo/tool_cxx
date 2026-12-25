#include <string>
#include <iostream>
#include <cstring>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>
#include <sstream>
#include <vector>
#include <iomanip>
using namespace std;

struct tagPiscProto{
    uint8_t head_1;					//帧头,B0
    uint8_t head_2;

    uint8_t frameLen_high;			//帧长度B2
    uint8_t frameLen_low;

    uint8_t protocalVersion_x;		//协议版本号,B4
    uint8_t protocalVersion_y;
    uint8_t protocalVersion_z;
    uint8_t protocalVersion_w;

    uint8_t deviceInfo[3];				//设备类型,B8

    uint8_t IPAddr[4];					//IP地址,B11

    uint8_t year;					//日期、时间,B15
    uint8_t month;
    uint8_t day;
    uint8_t hour;
    uint8_t minute;
    uint8_t secend;

    uint8_t invalied_01[43-21+1];       //B21-B43

    uint8_t poweroff;            //断电信号

    uint8_t invalied_04[90-45+1];       //B45-B90

    uint8_t alarm_emergency[24];			//报警器报警，B91

    uint8_t invalied_02[77];       //B115

    uint8_t alarm_fire_pre[5];			//火警报警，B192
    uint8_t alarm_fire[5];
    uint8_t alarm_door_unlock[4];			//门障碍报警，B202
    uint8_t alarm_door_close_block[4];
    uint8_t alarm_door_open_block[4];

    uint8_t invalied_03[38];       //B214

    uint8_t check;					//校验, B252
    uint8_t tail;					//帧尾，B253
};
struct tagPiscProto data_send;

#include <ctime>
void setDateTime(uint8_t* year, uint8_t* mon, uint8_t* day, uint8_t* hour, uint8_t* min, uint8_t* sec) {
    // 获取当前时间
    std::time_t now = std::time(nullptr);
    std::tm* now_tm = std::localtime(&now);

    // 提取并存储当前时间的各个部分
    *year = static_cast<uint8_t>(now_tm->tm_year + 1900 - 2000); // 获取年份 (减去2000使其符合两个字节)
    *mon  = static_cast<uint8_t>(now_tm->tm_mon + 1);            // 获取月份 (范围从0开始，因此加1)
    *day  = static_cast<uint8_t>(now_tm->tm_mday);               // 获取日期
    *hour = static_cast<uint8_t>(now_tm->tm_hour);               // 获取小时
    *min  = static_cast<uint8_t>(now_tm->tm_min);                // 获取分钟
    *sec  = static_cast<uint8_t>(now_tm->tm_sec);                // 获取秒钟
}

void sendMessage(const unsigned char *data, int size, const std::string& server_ip, int server_port) {
    int sockfd;
    struct sockaddr_in server_addr;

    // 创建Socket
    if ((sockfd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)) == -1) {
        std::cerr << "Error: Unable to create socket." << std::endl;
        return;
    }

    // 设置服务器地址和端口
    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_port = htons(server_port);
    if (inet_pton(AF_INET, server_ip.c_str(), &server_addr.sin_addr) <= 0) {
        std::cerr << "Error: Invalid server IP address." << std::endl;
        close(sockfd);
        return;
    }

    // 发送消息
    if (sendto(sockfd, data, size, 0, (struct sockaddr*)&server_addr, sizeof(server_addr)) == -1) {
        std::cerr << "Error: Unable to send message." << std::endl;
    } else {
        std::cout << "Message sent successfully." << std::endl;
    }

    // 关闭Socket
    close(sockfd);
}

void set_alarm_emergency(bool stat)
{
    if(stat)
    {
        data_send.alarm_emergency[0] = 2;
    }
    else
    {
        memset(data_send.alarm_emergency, 0, sizeof(data_send.alarm_emergency));
    }
}

void set_alarm_fire(bool stat)
{
    if(stat)
    {
        data_send.alarm_fire[0] = 0xff;
    }
    else
    {
        memset(data_send.alarm_fire, 0, sizeof(data_send.alarm_fire));
    }
}

void set_alarm_door_unlock(bool stat)
{
    if(stat)
    {
        data_send.alarm_door_unlock[0] = 0xff;
    }
    else
    {
        memset(data_send.alarm_door_unlock, 0, sizeof(data_send.alarm_door_unlock));
    }
}

void set_alarm_door_close_block(bool stat)
{
    if(stat)
    {
        data_send.alarm_door_close_block[0] = 0xff;
    }
    else
    {
        memset(data_send.alarm_door_close_block, 0, sizeof(data_send.alarm_door_close_block));
    }
}

void set_alarm_door_open_block(bool stat)
{
    if(stat)
    {
        data_send.alarm_door_open_block[0] = 0xff;
    }
    else
    {
        memset(data_send.alarm_door_open_block, 0, sizeof(data_send.alarm_door_open_block));
    }
}

void set_alarm_door_jianbi(bool stat)
{
    uint8_t *data = (uint8_t*)&data_send;
    if(stat)
    {
        data[227] = 0xff;
    }
    else
    {
        data[227] = 0;
    }
}

void setCurrentTime()
{
    setDateTime(&data_send.year, &data_send.month, &data_send.day, &data_send.hour, &data_send.minute, &data_send.secend);
}

void setAlarmAll(bool stat)
{
    set_alarm_emergency(stat);
    set_alarm_fire(stat);
    set_alarm_door_unlock(stat);
    set_alarm_door_close_block(stat);
    set_alarm_door_jianbi(stat);
}

int main()
{
    std::string init_data = "7e8100fa01000000020902ac1007791805190e200a0100010401000000000022330a170a0a014021000000000200000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000055a727716757771e0800000000000000000000000000000000000000000000000000ffffffffffffff0000ffffffffffff0000ff0f7efc00003f000000000000000000000000000000000000000000000000000000000000000000000000000000000f0000000000000000000000000000000000000000000000005efe";
    std::vector<unsigned char>binary_data;
    for (size_t i = 0; i < init_data.length(); i += 2) {
        std::string byte_string = init_data.substr(i, 2);
        unsigned char byte = static_cast<unsigned char>(std::stoi(byte_string, nullptr, 16));
        binary_data.push_back(byte);
    }
    // 输出转换后的数据以验证
    std::cout << "Binary data: ";
    for (unsigned char byte : binary_data) {
        std::cout << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(byte)/* << " "*/;
    }
    std::cout << std::dec << std::endl; // 恢复为十进制输出格式

    memcpy(&data_send, binary_data.data(), 2*sizeof(struct tagPiscProto));

    int seconds = 0;
    while(true)
    {
        if(seconds == 0)
        {
            setAlarmAll(true);
        }

        if(seconds == 10)
        {
            setAlarmAll(false);
            set_alarm_emergency(true);
        }

        if(seconds == 20)
        {
            setAlarmAll(false);
            set_alarm_fire(true);
        }

        if(seconds == 30)
        {
            setAlarmAll(false);
            set_alarm_door_unlock(true);
        }

        if(seconds == 40)
        {
            setAlarmAll(false);
            set_alarm_door_close_block(true);
        }

        if(seconds == 50)
        {
            setAlarmAll(false);
            set_alarm_door_jianbi(true);
        }

        if(seconds == 60)
        {
            setAlarmAll(false);
        }

        if(seconds == 100)
        {
            setAlarmAll(false);
            seconds = 0;
        }

        setCurrentTime();
        sendMessage((uint8_t*)&data_send, sizeof(struct tagPiscProto), "239.192.0.1", 9001);

        seconds += 1;
        sleep(1);
    }

    return 0;
}

