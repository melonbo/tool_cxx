#ifndef GLOBAL_H
#define GLOBAL_H

//组播发送数据帧
struct tagNvrSendProtocal{
    char head_1;				//帧头
    char head_2;

    char frameLen_high;		//帧长度
    char frameLen_low;

    char protocalVersion_x;	//协议版本号
    char protocalVersion_y;
    char protocalVersion_z;
    char protocalVersion_w;

    char deviceType;			//设备类型
    char roomNumber;		//车厢号
    char deviceNumber;		//设备号

    unsigned char IPAddr[4];		//IP地址

    char year;				//时间
    char month;
    char day;
    char hour;
    char minute;
    char secend;

    char softwareVersion_x;	//软件版本
    char softwareVersion_y;
    char softwareVersion_z;
    char softwareVersion_w;

    char hardwareVersion_x;	//硬件版本
    char hardwareVersion_y;
    char hardwareVersion_z;
    char hardwareVersion_w;

    unsigned char frameNumber_4;//帧序号，high
    unsigned char frameNumber_3;
    unsigned char frameNumber_2;
    unsigned char frameNumber_1;//帧序号，low

    char diskVolume_total_high;		//硬盘容量
    char diskVolume_total_low;
    char diskVolume_surplus_high;
    char diskVolume_surplus_low;

    char sysDiskVolume_total_high;		//系统盘容量
    char sysDiskVolume_total_low;
    char sysDiskVolume_surplus_high;
    char sysDiskVolume_surplus_low;

    char dataDiskVolume_total_high;		//数据盘容量
    char dataDiskVolume_total_low;
    char dataDiskVolume_surplus_high;
    char dataDiskVolume_surplus_low;

    char cpu_use_rate_total;            //CPU总使用率
    char cpu_use_rate_app;              //CPU程序使用率
    char cpu_temperature;               //CPU温度

    char cameraStat[40];				//摄像机状态
    char vod_mode;                  //媒体播放模式
    char errorNumber01;				//故障号码
    char errorNumber02;             //故障号码

    char reserve[5];

    char check;						//校验
    char tail;						//帧尾
};

//组播接收数据帧
struct tagPiscProto{
    char head_1;					//帧头,B0
    char head_2;

    char frameLen_high;			//帧长度B2
    char frameLen_low;

    char protocalVersion_x;		//协议版本号,B4
    char protocalVersion_y;
    char protocalVersion_z;
    char protocalVersion_w;

    char deviceInfo[3];				//设备类型,B8

    char IPAddr[4];					//IP地址,B11

    char year;					//日期、时间,B15
    char month;
    char day;
    char hour;
    char minute;
    char secend;

    char invalied_01[70];       //B21

    char statAlarm[24];			//报警器报警，B91

    char invalied_02[77];       //B115

    char alarmFire[10];			//火警报警，B192
    char alarmDoor[12];			//门障碍报警，B202

    char invalied_03[38];       //B214

    char check;					//校验, B252
    char tail;					//帧尾，B253
};

#endif // GLOBAL_H
