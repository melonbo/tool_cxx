//#include <QCoreApplication>
#include "onvif/CameraConfig.h"
#include <getopt.h>
#include <sstream>
#include <ctime>

char username[] = "admin";
char password[] = "waycom12345";

int main(int argc, char*argv[])
{
    int num = 100;
    IP *ip_array;
    int ret = camera_findAll(&ip_array, &num);
    printf("find %d camera\n", ret);
    for(int i=0; i<ret; i++)
    {
        printf("%s\n", ip_array[i].ip);
    }
}


