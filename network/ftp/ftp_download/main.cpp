#include "widget.h"
#include <QApplication>
//#include <winsock2.h>
#include "ftplib.h"

int main(int argc, char *argv[])
{
    QApplication a(argc, argv);

    Widget w;
    w.setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Expanding);
    w.show();

    return a.exec();
}
