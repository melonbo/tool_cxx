#include "config/util.h"
#include <iostream>
#include <unistd.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
//#include <sys/ioctl.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <arpa/inet.h>
#include <stdio.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <stdio.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <linux/fb.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#define CMON_DOMAIN "/tmp/CMON.domain"
using namespace std;
#define MAX_CLIENT_NUM 10
extern struct tagHostDevice HostDevice;
extern struct tagPreviewProto previewFrame;

int initReceiveSocket()
{
    int listen_fd;
    int ret;
    struct sockaddr_un local_addr;
    listen_fd=socket(PF_UNIX,SOCK_STREAM,0);
    if(listen_fd<0)
    {
      perror("cannot create communication socket");
      return -1;
    }
    //set server addr_param
    local_addr.sun_family=AF_UNIX;
    strncpy(local_addr.sun_path,CMON_DOMAIN,sizeof(local_addr.sun_path)-1);
    unlink(CMON_DOMAIN);
    //bind sockfd & addr
    ret=bind(listen_fd,(struct sockaddr*)&local_addr,sizeof(local_addr));
    if(ret==-1)
    {
      perror("cannot bind server socket");
      close(listen_fd);
      unlink(CMON_DOMAIN);
      return -1;
    }
    //listen sockfd
    ret=listen(listen_fd,1);
    if(ret==-1)
    {
      perror("cannot listen the client connect request");
      close(listen_fd);
      unlink(CMON_DOMAIN);
      return -1;
    }

    return listen_fd;
}

int getString(const char* file, const char* section, const char* item, char* value)
{
    FILE *fp=fopen(file, "r");
    if(fp == NULL) return -1;

    char line[100];
    while(!feof(fp))
    {
        fgets(line, 100, fp);
        if(*line=='['&&(0==strncmp(line+1, section, strlen(section))))
        {
            while(!feof(fp))
            {
                fgets(line, 100, fp);
                if(*line == '[')
                    break;

                if(0==strncmp(line, item, strlen(item)))
                {
                    if(char *p=strchr(line, '='))
                    {
                        snprintf(value,  strchr(line, '\n')-p, "%s", p+1);
                        fclose(fp);
                        printf("read config, section %s, item %s, value %s\n", section, item, value);
                        return 0;
                    }
                }
            }

        }
    }
    fclose(fp);
    printf("read config error, section %s, item %s\n", section, item);
    return -1;
}
int getNumber(const char* file, const char* section, const char* item, int &num, int default_num)
{
    char tmp[20];
    char ret = 0;
    ret = getString(file, section, item, tmp);
    if(ret == -1)
    {
        num = default_num;
        printf("read config, section %s, item %s, value default %d\n", section, item, default_num);
        return -1;
    }
    else
    {
        num = atoi(tmp);
        printf("read config, section %s, item %s, value %d\n", section, item, num);
        return num;
    }
}

void readConfigFile(const char *file)
{
    char str[100];
    getNumber(file, "SYS", "IPC_NUM", HostDevice.ipc_num, 18);
    getNumber(file, "SYS", "WIN_W", HostDevice.win_w, 1024);
    getNumber(file, "SYS", "WIN_H", HostDevice.win_h, 768);
    getNumber(file, "SYS", "SHOW_W", HostDevice.show_w, 840);
    getNumber(file, "SYS", "SHOW_H", HostDevice.show_h, 640);

    for(int i=0;i<HostDevice.ipc_num;i++)
    {
        sprintf(str, "IPC-%02d", i+1);
        getString(file, str, "IP", HostDevice.IPC[i].addr);
        getString(file, str, "username", HostDevice.IPC[i].username);
        getString(file, str, "password", HostDevice.IPC[i].password);
        getString(file, str, "stream_type", HostDevice.IPC[i].type);
        getString(file, str, "factory", HostDevice.IPC[i].factory);

        if(0 == strcmp(HostDevice.IPC[i].factory, "hk"))
            sprintf(HostDevice.IPC[i].uri, "rtsp://%s:%s@%s:554/h264/ch1/sub/av_stream", HostDevice.IPC[i].username, HostDevice.IPC[i].password, HostDevice.IPC[i].addr);
        else if(0 == strcmp(HostDevice.IPC[i].factory, "dahua"))
            sprintf(HostDevice.IPC[i].uri, "rtsp://%s:%s@%s:554/cam/realmonitor?channel=1&subtype=1", HostDevice.IPC[i].username, HostDevice.IPC[i].password, HostDevice.IPC[i].addr);
        else
            printf("ipc factory %s error\n", HostDevice.IPC[i].factory);
        printf("ipc %d addr %s\n", i, HostDevice.IPC[i].uri);
    }

}


uint *fbmmap;
u_char pdata[1024*768*3*10]={0};
static struct fb_fix_screeninfo fixinfo;
static struct fb_var_screeninfo varinfo;

void fb_drawbmp(uint height,uint width,unsigned char* pdata)
{
    uint x,y,cnt;
    uint a = height*width*3;
    uint cnt1 = 0;
    uint* p = fbmmap;
    for(x=0; x<height; x++)
        for(y=0; y<width; y++)
        {
            cnt = x*(varinfo.xres)+y;       // LCD像素位置
            cnt1 = (x*width+width-y)*3;         // 图片像素位置,width-y用于解决图像显示左右反了的问题
            *(p+cnt) = (pdata[cnt1]<<0) | (pdata[cnt1+1]<<8) | (pdata[cnt1+2]<<16);
        }
}

void clearFramebuffer()
{
    int fb_fd = -1;
    int ret;
    fb_fd = open("/dev/fb0", O_RDWR);
    ret = ioctl(fb_fd, FBIOGET_VSCREENINFO, &varinfo);
    ret = ioctl(fb_fd, FBIOGET_FSCREENINFO, &fixinfo);

    fbmmap = (uint*)mmap(NULL, fixinfo.smem_len, PROT_READ | PROT_WRITE, MAP_SHARED,
            fb_fd, 0);
    if(NULL == fbmmap){
            printf("mmap memeory error.\n");
            exit(0);
        }
    fb_drawbmp(HostDevice.show_h,HostDevice.show_w,pdata);
    close(fb_fd);
}

