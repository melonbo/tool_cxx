#-------------------------------------------------
#
# Project created by QtCreator 2019-02-19T09:56:56
#
#-------------------------------------------------
QT -= gui
QT += core
QT += sql
CONFIG += debug
TARGET = RTPSender
TEMPLATE = app
UI_DIR  = obj/Gui
MOC_DIR = obj/Moc
OBJECTS_DIR = obj/ObjDESTDIR = $${PWD}/bin
QMAKE_CXXFLAGS += -std=c++11 -fpermissive -O0

contains(QT_ARCH, "arm"){
DEFINES += ARCH_ARM
INCLUDEPATH += /home/sad/res/lib_ffmpeg-4.1.4_arm/include
INCLUDEPATH += /home/sad/res/lib_gb28181/a9/lib_jrtp/include
INCLUDEPATH += /home/sad/res/lib_gb28181/a9/libexosip2-5.1.2/include
INCLUDEPATH += /home/sad/res/lib_gb28181/a9/libosip2-5.1.2/include
INCLUDEPATH += /home/sad/res/lib_gb28181/a9/lib_yaml/include
INCLUDEPATH += /home/sad/res/lib_gb28181/a9/lib_mxml/include
INCLUDEPATH += /home/sad/res/lib_gb28181/a9/lib_pcap/

LIBS += -L/home/sad/res/lib_ffmpeg-4.1.4_arm/lib -lavcodec -lavdevice -lavfilter -lavformat -lavutil -lswresample -lswscale \
        -L/home/sad/res/lib_x264_arm/lib -lx264
LIBS += -L/home/sad/res/lib_gb28181/a9/libexosip2-5.1.2/lib -leXosip2 \
        -L/home/sad/res/lib_gb28181/a9/libosip2-5.1.2/lib -losip2 -losipparser2 \
        -L/home/sad/res/lib_gb28181/a9/lib_mxml/lib -lmxml \
        -L/home/sad/res/lib_gb28181/a9/lib_yaml -lyaml-cpp \
        -L/home/sad/res/lib_gb28181/a9/lib_jrtp/libs -ljrtp \
        -L/home/sad/res/lib_gb28181/a9/lib_pcap/pcap -lpcap

}else{
INCLUDEPATH += /home/sad/res/lib-ffmpeg_4.1.4-x86-ubuntu/include
INCLUDEPATH += /home/sad/res/lib_gb28181/x86/lib_jrtp/include
INCLUDEPATH += /home/sad/res/lib_gb28181/x86/libexosip2-5.1.2/include
INCLUDEPATH += /home/sad/res/lib_gb28181/x86/libosip2-5.1.2/include
INCLUDEPATH += /home/sad/res/lib_gb28181/x86/lib_yaml/include
INCLUDEPATH += /home/sad/res/lib_gb28181/x86/lib_mxml/include
INCLUDEPATH += /home/sad/res/lib_gb28181/x86/lib_pcap/

LIBS += -L/home/sad/res/lib-ffmpeg_4.1.4-x86-ubuntu/lib -lavcodec -lavdevice -lavfilter -lavformat -lavutil -lswresample -lswscale \
        -L/home/sad/res/lib_x264_x86/lib -lx264
LIBS += -L/home/sad/res/lib_gb28181/x86/libexosip2-5.1.2/lib -leXosip2 \
        -L/home/sad/res/lib_gb28181/x86/libosip2-5.1.2/lib -losip2 -losipparser2 \
        -L/home/sad/res/lib_gb28181/x86/lib_mxml/lib -lmxml \
        -L/home/sad/res/lib_gb28181/x86/lib_yaml/lib -lyaml-cpp \
        -L/home/sad/res/lib_gb28181/x86/lib_jrtp/libs -ljrtp \
        -L/home/sad/res/lib_gb28181/x86/lib_pcap/pcap -lpcap
}

INCLUDEPATH += gui/
INCLUDEPATH += util/
INCLUDEPATH += server/
INCLUDEPATH += client/


SOURCES += main.cpp \
    gui/QPlatform.cpp \
    client/device.cpp \
    client/gb28181_header_maker.cpp \
    client/HexStringUtils.cpp \
    client/LoadH264.cpp \
    client/NaluProvider.cpp \
    client/netclient.cpp \
    client/pugixml.cpp \
    client/h264_parser.c \
    client/playback.cpp \
    client/tsMuxer/src/misc.c \
    client/tsMuxer/src/pes.c \
    client/tsMuxer/src/ps_demux.c \
    client/tsMuxer/src/ps_stream.c \
    client/tsMuxer/src/ts_demux.c \
    client/tsMuxer/src/ts_stream.c \
    client/streamBridge.cpp \
    util/util.cpp

HEADERS += \
    gui/QPlatform.h \
    client/bits.h \
    client/common.h \
    client/device.h \
    client/gb28181_header_maker.h \
    client/h264_parser.h \
    client/HexStringUtils.h \
    client/LoadH264.h \
    client/Message.h \
    client/Nalu.h \
    client/NaluProvider.h \
    client/NaluType.h \
    client/netclient.h \
    client/pugixml.hpp \
    client/playback.h \
    client/tsMuxer/include/litets.h \
    client/tsMuxer/include/streamdef_le.h \
    client/streamBridge.h \
    util/util.h

SOURCES += \
    server/AppConfig.cpp \
    server/Mutex/Cond.cpp \
    server/Mutex/Mutex.cpp \
    server/GB28181Server/GB28181Server.cpp \
    server/MD5/HTTPDigest.cpp \
    server/MD5/MD5.cpp \
    server/RtpReceiver/RtpReceiver.cpp \
    server/Device/CameraDevice.cpp \
    server/Device/VideoChannel.cpp \
    server/Thread/CommonThread.cpp \
    server/Thread/DataListThread.cpp

HEADERS += \
    server/types.h \
    server/AppConfig.h \
    server/Mutex/Cond.h \
    server/Mutex/Mutex.h \
    server/GB28181Server/GB28181Server.h \
    server/MD5/HTTPDigest.h \
    server/MD5/MD5.h \
    server/EventHandle/EventHandle.h \
    server/RtpReceiver/RtpReceiver.h \
    server/Device/CameraDevice.h \
    server/Device/VideoChannel.h \
    server/Thread/CommonThread.h \
    server/Thread/DataListThread.h




