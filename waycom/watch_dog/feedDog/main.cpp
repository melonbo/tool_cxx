//#include "/opt/fsl-imx-fb/4.9.88-2.0.0/sysroots/cortexa9hf-neon-poky-linux-gnueabi/usr/include/linux/fcntl.h"
#include <QCoreApplication>
#include <sys/ioctl.h>
#include <stdio.h>
#include <unistd.h>
#include <sys/param.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <stdlib.h>
#include <fcntl.h>

#define DEV_GPIO "/dev/user_gpio"
#define GPIO_IOC_MAGIC   'G'
#define IOCTL_GPIO_SETOUTPUT              _IOW(GPIO_IOC_MAGIC, 0, int)
#define IOCTL_GPIO_SETINPUT               _IOW(GPIO_IOC_MAGIC, 1, int)
#define IOCTL_GPIO_SETVALUE               _IOW(GPIO_IOC_MAGIC, 2, int)
#define IOCTL_GPIO_GETVALUE                   _IOR(GPIO_IOC_MAGIC, 3, int)

typedef struct {
    int pin;
    int data;
    int usepullup;
}gpio_arg;

int setGPIO(int group, int bit, int value)
{
    gpio_arg temp_data;

    int fd = open("/dev/user_gpio", O_RDWR);
    if(fd < 0)
    {
        printf("Error device open fail! %d\n", fd);
        return -1;
    }

    temp_data.pin = (group-1)*32 + bit;
    temp_data.data = value;
    temp_data.usepullup = 1;
    ioctl(fd, IOCTL_GPIO_SETOUTPUT,&temp_data);
    close(fd);

    return 0;
}

int main()
{
    bool flag = true;
    while(1)
    {
        flag = !flag;
        setGPIO(1, 6, flag);//nvr  watch dog
        setGPIO(2, 6, flag);//trds watch dog
        //printf("feed dog %d\n", flag);
        sleep(5);
    }
}


//int main(int argc, char *argv[])
//{
//    QCoreApplication a(argc, argv);

//    return a.exec();
//}
