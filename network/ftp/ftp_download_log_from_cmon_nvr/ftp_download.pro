#-------------------------------------------------
#
# Project created by QtCreator 2023-11-06T16:08:49
#
#-------------------------------------------------

QT += core gui
QT += network
greaterThan(QT_MAJOR_VERSION, 4): QT += widgets

TARGET = logDownloadByFtp
TEMPLATE = app
LIBS += -lws2_32
QMAKE_CXXFLAGS += -fpermissive

DEFINES += QT_DEPRECATED_WARNINGS

SOURCES += \
        main.cpp \
        widget.cpp \
        ftplib.cpp \
        FtpDownloader.cpp \
        ConfigManager.cpp \
        FileManager.cpp \
        MulticastDiscovery.cpp

HEADERS += \
        widget.h \
        ftplib.h \
        FtpDownloader.h \
        ConfigManager.h \
        FileManager.h \
        MulticastDiscovery.h

FORMS += \
        widget.ui