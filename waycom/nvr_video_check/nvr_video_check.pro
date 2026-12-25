QT       += core gui network

greaterThan(QT_MAJOR_VERSION, 4): QT += widgets

CONFIG += c++17

# You can make your code fail to compile if it uses deprecated APIs.
# In order to do so, uncomment the following line.
#DEFINES += QT_DISABLE_DEPRECATED_BEFORE=0x060000    # disables all the APIs deprecated before Qt 6.0.0

INCLUDEPATH += $$PWD/lib/libssh2/include
LIBS += -L$$PWD/lib/libssh2/lib -lssh2

SOURCES += \
    Channel.cpp \
    Client.cpp \
    Debug.cpp \
    Process.cpp \
    Types.cpp \
    main.cpp \
    mainwindow.cpp

HEADERS += \
    QSsh/Channel.h \
    QSsh/Client.h \
    QSsh/Debug.h \
    QSsh/Process.h \
    QSsh/Types.h \
    lib/libssh2/include/libssh2.h \
    lib/libssh2/include/libssh2_publickey.h \
    lib/libssh2/include/libssh2_sftp.h \
    mainwindow.h

FORMS += \
    mainwindow.ui

# Default rules for deployment.
qnx: target.path = /tmp/$${TARGET}/bin
else: unix:!android: target.path = /opt/$${TARGET}/bin
!isEmpty(target.path): INSTALLS += target
