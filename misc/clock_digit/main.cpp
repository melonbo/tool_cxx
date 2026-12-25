#include "widget.h"
#include <QApplication>
#include <stdlib.h>
#include <unistd.h>
#include <thread>

int main(int argc, char *argv[])
{
    QApplication a(argc, argv);

    Widget w;
    w.show();

    return a.exec();
}
