#include <iostream>
#include <unistd.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
//#include <sys/ioctl.h>
#include <pthread.h>
#include <thread>
#include <net/if.h>
#include <net/if_arp.h>
#include <arpa/inet.h>
#include "preview/CameraPreview.h"
#include <stdio.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/un.h>
#include  "config/util.h"
#include "localClient.h"
#include <sys/prctl.h>
#include <config/segvCatch.h>


CameraPreview preview;
struct tagPreviewProto previewFrame;
LocalClient localSocket;
char recv_buf[1024];
struct tagHostDevice HostDevice;
void dataDeal(char* data, int num)
{
    if(num >=sizeof(tagFrame))
    {
        for(int i=0; i<sizeof(tagFrame); i++)
        {
            printf("%02x ", data[i]);
        }
        printf("\n");

        tagFrame *recv_frame = (tagFrame*)data;
        if(recv_frame->head_01 == 0xff && recv_frame->tail == 0xfe)
        {
            preview.setPlayChannel(*recv_frame);
        }
    }
}

tagFrame frame_init = {0xff, 0xff, 0x04, 0x01, 0x02, 0x01, 0x02, 0x03, 0x01, 0x01, 0x01, 0x01, 0xfe};
int main(int argc, char *argv[])
{
    if(argc == 2){
        frame_init.mode = 1;
        frame_init.ipc_channel[0] = atoi(argv[1]);
    }else if(argc == 5){
        frame_init.mode = 4;
        frame_init.ipc_channel[0] = atoi(argv[1]);
        frame_init.ipc_channel[1] = atoi(argv[2]);
        frame_init.ipc_channel[2] = atoi(argv[3]);
        frame_init.ipc_channel[3] = atoi(argv[4]);
    }else{
        printf("argc num is %d, shold be 1 or 5\n", argc);
    }

    initSegvCatch();
    readConfigFile("/home/root/app/config.ini");
    gst_init (&argc, &argv);
    preview.init();
    preview.setPlayChannel(frame_init);
//    localSocket.setDomainRecv(DOMAIN_CMON2PREVIEW);
//    localSocket.setDomainSend(DOMAIN_PREVIEW2CMON);
//    localSocket.initReceiveSocket();
//    localSocket.setCallBackFunc(dataDeal);
//    std::thread([&]{prctl(PR_SET_NAME, "previewSendData");while(1){preview.initSendFrame();localSocket.sendData((char*)(&previewFrame), sizeof(struct tagPreviewProto));sleep(5);}}).detach();
//    std::thread([&]{localSocket.receiveData();}).detach();

    while(1){
        sleep(1);
    }
    return 0;
}
