#include "mainwindow.h"
#include <QApplication>
#include <QMetaType>
#include "videoparser.h"

int main(int argc, char *argv[])
{
    QApplication a(argc, argv);
    qRegisterMetaType<VideoInfo>("VideoInfo");
    MainWindow w;
    w.show();

    return a.exec();
}
