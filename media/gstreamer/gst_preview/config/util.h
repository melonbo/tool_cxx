#ifndef UTIL_H
#define UTIL_H
#define MAX_IPC 40
#define STR_LEN 128
#define DOMAIN_CMON2PREVIEW "/tmp/CMON2PREVIEW.domain"
#define DOMAIN_PREVIEW2CMON "/tmp/PREVIEW2CMON.domain"
typedef struct{
    char head_01;
    char head_02;
    char mode;
    char side;
    char ipc_channel[4];
    char ipc_alarm[4];
    char tail;
}tagFrame;

struct tagIPC{
    char addr[STR_LEN];           //ip of ipc
    char uri[STR_LEN];              //rtsp uri
    char username[STR_LEN];
    char password[STR_LEN];
    char type[STR_LEN];           //digit or analog
    char factory[STR_LEN];        //hk or dahua
};//atribute of an IPC

struct tagHostDevice{
    int ipc_num;                //number of ipc
    int win_w;
    int win_h;
    int show_w;
    int show_h;
    struct tagIPC IPC[MAX_IPC];
};

//PREVIEW2CMON进程间通信
struct tagPreviewProto{
    char head;
    char pipeState[5];
    char ipc[4];
    char tail;
};

typedef void (*DataDealCallBack)(char *data, int size);
void readConfigFile(const char *file);
int initReceiveSocket();
void clearFramebuffer();

#endif // UTIL_H
