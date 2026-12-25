#include "widget.h"
#include <QApplication>
//#include <winsock2.h>
#include "ftplib.h"
#include "dialog_video_check.h"
#include <videobar.h>
#include <QDir>
#include <util.h>

char channelName_CD1[30][10] = {
    "TC1-1", "TC1-2", "TC1-3",
    "1-1", "1-2", "1-3", "1-4", "2-1", "2-2", "2-3", "2-4", "3-1", "3-2", "3-3", "3-4",
    "4-1", "4-2", "4-3", "4-4", "5-1", "5-2", "5-3", "5-4", "6-1", "6-2", "6-3", "6-4",
    "TC2-1", "TC2-2", "TC2-3"
};

char channelName_BJ6[22][10] = {
    "TC1-1", "TC1-2", "TC1-3",
    "1-1", "1-2", "2-1", "2-2", "3-1", "3-2", "4-1", "4-2",
    "5-1", "5-2", "6-1", "6-2", "7-1", "7-2", "8-1", "8-2",
    "TC2-1", "TC2-2", "TC2-3"
};

char channelName_BJ15[18][10] = {
    "TC1-1", "TC1-2", "TC1-3",
    "1-1", "1-2", "2-1", "2-2", "3-1", "3-2",
    "4-1", "4-2", "5-1", "5-2", "6-1", "6-2",
    "TC2-1", "TC2-2", "TC2-3"
};

char channelName_TJ2[32][10] = {
    "TC1-1", "TC1-2", "TC1-3", "TC1-4",
    "1-1", "1-2", "2-1", "2-2", "3-1", "3-2",
    "4-1", "4-2", "5-1", "5-2", "6-1", "6-2",
    "TC2-1", "TC2-2", "TC2-3", "TC2-4"
};

char channelName_SY3[32][10] = {
    "TC1-1", "2-弓", "TC1-2", "TC1-3",
    "1-1", "1-2", "1-3", "1-4", "2-1", "2-2", "2-3", "2-4", "3-1", "3-2", "3-3", "3-4",
    "4-1", "4-2", "4-3", "4-4", "5-1", "5-2", "5-3", "5-4", "6-1", "6-2", "6-3", "6-4",
    "TC2-1", "5-弓", "TC2-2", "TC2-3"
};

char channelName_NB8[38][10] = {
    "TC1-1", "TC1-2", "TC1-3", "TC1-4", "TC1-5", "TC1-6", "TC1-7",
    "1-1", "1-2", "1-3", "1-4", "2-1", "2-2", "2-3", "2-4", "3-1", "3-2", "3-3", "3-4",
    "4-1", "4-2", "4-3", "4-4", "5-1", "5-2", "5-3", "5-4", "6-1", "6-2", "6-3", "6-4",
    "TC2-1", "TC2-2", "TC2-3", "TC2-4", "TC2-5", "TC2-6", "TC2-7"
};

int main(int argc, char *argv[])
{
    QApplication a(argc, argv);
    build_timestamp_table(YEAR_START, YEAR_STOP);

    Widget w;
    w.setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Expanding);
    w.show();

//    Dialog_video_check dialog;
//    dialog.exec();

    return a.exec();
}
