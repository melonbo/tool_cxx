TEMPLATE = app
CONFIG += console c++11
CONFIG -= app_bundle
CONFIG -= qt
QMAKE_CXXFLAGS += -std=c++11 -Wwrite-strings -fpermissive

INCLUDEPATH += /opt/fsl-imx-fb/4.9.88-2.0.0/recipe-sysroot/usr/include/gstreamer-1.0
INCLUDEPATH += /opt/fsl-imx-fb/4.9.88-2.0.0/recipe-sysroot/usr/lib/glib-2.0/include
INCLUDEPATH += /opt/fsl-imx-fb/4.9.88-2.0.0/recipe-sysroot/usr/include/glib-2.0
INCLUDEPATH += /opt/fsl-imx-fb/4.9.88-2.0.0/recipe-sysroot/usr/include/cairo
INCLUDEPATH += /opt/fsl-imx-fb/4.9.88-2.0.0/sysroots/cortexa9hf-neon-poky-linux-gnueabi/usr/include/
INCLUDEPATH += /opt/fsl-imx-fb/4.9.88-2.0.0/sysroots/cortexa9hf-neon-poky-linux-gnueabi/usr/include/c++/7.3.0/

LIBS += -L/opt/fsl-imx-fb/4.9.88-2.0.0/sysroots/cortexa9hf-neon-poky-linux-gnueabi/lib/ -lpthread
LIBS += -L/opt/fsl-imx-fb/4.9.88-2.0.0/sysroots/cortexa9hf-neon-poky-linux-gnueabi/lib/ -lcrypto
LIBS += -L/opt/fsl-imx-fb/4.9.88-2.0.0/recipe-sysroot/usr/lib -lgstreamer-1.0  -lgstapp-1.0 -lgstbase-1.0 -lgobject-2.0 -lglib-2.0
LIBS += -L/opt/fsl-imx-fb/4.9.88-2.0.0/sysroots/cortexa9hf-neon-poky-linux-gnueabi/usr/lib/ -lssl -lbz2 -lz -llzma
LIBS += -L/opt/fsl-imx-fb/4.9.88-2.0.0/recipe-sysroot/usr/lib -lcairo -lcairo-gobject -lpixman-1 -lfontconfig -lpthread_nonshared


SOURCES += main.cpp \
    playHttpStreams.cpp

HEADERS += \
    playHttpStreams.h
