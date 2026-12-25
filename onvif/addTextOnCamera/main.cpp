//#include <QCoreApplication>
#include "onvif/CameraConfig.h"
#include <getopt.h>
#include <sstream>
#include <ctime>

char username[] = "admin";
char password[] = "waycom12345";

int main(int argc, char*argv[])
{
    CameraConfig *configCamera = new CameraConfig();

    configCamera->init(argv[1], username, password);
    configCamera->setCameraAlarmOsd(argv[2]);
}


