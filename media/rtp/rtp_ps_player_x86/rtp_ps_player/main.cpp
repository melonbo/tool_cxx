#include <QtWidgets/QApplication>
#include <QtWidgets/QMainWindow>
#include <QTextCodec>
int main(int argc, char *argv[])
{
    QApplication a(argc, argv);

    QMainWindow w;
    w.show();
    
    return a.exec();
}
