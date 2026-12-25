QT       += core gui network

greaterThan(QT_MAJOR_VERSION, 4): QT += widgets

CONFIG += c++17

# 强制使用 console 子系统，确保 printf 输出可见
QMAKE_LFLAGS -= -Wl,-subsystem,windows
QMAKE_LFLAGS += -Wl,-subsystem,console

win32: {
    QMAKE_LFLAGS_RELEASE = -Wl,-s -Wl,-subsystem,console -mthreads
    QMAKE_LFLAGS_DEBUG = -Wl,-subsystem,console -mthreads
}

# You can make your code fail to compile if it uses deprecated APIs.
# In order to do so, uncomment the following line.
#DEFINES += QT_DISABLE_DEPRECATED_BEFORE=0x060000    # disables all the APIs deprecated before Qt 6.0.0
INCLUDEPATH += include
LIBS += $$PWD/lib/libQSsh.a
SOURCES += \
    main.cpp \
    mainwindow.cpp \
    SShClient.cpp

HEADERS += \
    mainwindow.h \
    SShClient.h

FORMS += \
    mainwindow.ui

# Default rules for deployment.
qnx: target.path = /tmp/$${TARGET}/bin
else: unix:!android: target.path = /opt/$${TARGET}/bin
!isEmpty(target.path): INSTALLS += target
