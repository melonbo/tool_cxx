#-------------------------------------------------
#
# Project created by QtCreator 2019-01-10T17:46:10
#
#-------------------------------------------------
CONFIG += c++11 console
CONFIG -= app_bundle
CONFIG -= qt
TEMPLATE = app

TARGET = onvif_tool
#CONFIG   += yocto
#CONFIG   += rk3288
CONFIG   += rk3568
#CONFIG += DESKTOP

TEMPLATE = app
QMAKE_CXXFLAGS += -std=c++11 -fpermissive -O0

QMAKE_CXXFLAGS += -fpermissive
DEFINES += WITH_OPENSSL

yocto{
LIBS += -L/opt/fsl-imx-fb/4.9.88-2.0.0/sysroots/cortexa9hf-neon-poky-linux-gnueabi/usr/lib -lcrypto -lssl

INCLUDEPATH += /opt/fsl-imx-fb/4.9.88-2.0.0/recipe-sysroot/usr/include/gstreamer-1.0
INCLUDEPATH += /opt/fsl-imx-fb/4.9.88-2.0.0/recipe-sysroot/usr/lib/glib-2.0/include
INCLUDEPATH += /opt/fsl-imx-fb/4.9.88-2.0.0/recipe-sysroot/usr/include/glib-2.0
INCLUDEPATH += /opt/fsl-imx-fb/4.9.88-2.0.0/recipe-sysroot/usr/include

INCLUDEPATH += /opt/fsl-imx-fb/4.9.88-2.0.0/sysroots/cortexa9hf-neon-poky-linux-gnueabi/usr/include/ \
                /opt/fsl-imx-fb/4.9.88-2.0.0/sysroots/cortexa9hf-neon-poky-linux-gnueabi/usr/include/c++/7.3.0/
}

rk3288{
LIBS += -L/home/rpdzkj/rk3288-linux/buildroot/output/rockchip_rk3288/host/arm-buildroot-linux-gnueabihf/sysroot/usr/lib -lcrypto
LIBS += -L/home/rpdzkj/rk3288-linux/buildroot/output/rockchip_rk3288/host/arm-buildroot-linux-gnueabihf/sysroot/usr/lib/ -lssl
}

DESKTOP{
LIBS += -L/lib/x86_64-linux-gnu/ -lssl -lcrypto
}

rk3568{
LIBS += -L/home/forlinx/rk3568/OK3568-linux-source/buildroot/output/OK3568/target/usr/lib/ -lssl
LIBS += -L/home/forlinx/rk3568/OK3568-linux-source/buildroot/output/OK3568/target/usr/lib/ -lcrypto
}


SOURCES += main.cpp \
    onvif/wsseapi.cpp \
    onvif/wsaapi.cpp \
    onvif/threads.cpp \
    onvif/stdsoap2.cpp \
    onvif/soapClient.cpp \
    onvif/soapC.cpp \
    onvif/smdevp.cpp \
    onvif/mecevp.cpp \
    onvif/duration.cpp \
    onvif/dom.cpp \
    onvif/CameraConfig.cpp \
    onvif/onvif_comm.c \
    onvif/onvif_dump.c

HEADERS += \
    onvif/wsseapi.h \
    onvif/wsdd.h \
    onvif/wsaapi.h \
    onvif/threads.h \
    onvif/stdsoap2.h \
    onvif/soapStub.h \
    onvif/soapH.h \
    onvif/smdevp.h \
    onvif/mecevp.h \
    onvif/CameraConfig.h \    
    onvif/onvif_comm.h \
    onvif/onvif_dump.h



FORMS +=
