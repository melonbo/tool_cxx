#-------------------------------------------------
#
# Project created by QtCreator 2026-05-12T09:20:47
#
#-------------------------------------------------

QT       += core gui

greaterThan(QT_MAJOR_VERSION, 4): QT += widgets

TARGET = image_snap_shot
TEMPLATE = app

DEFINES += QT_DEPRECATED_WARNINGS

CONFIG += c++11

SOURCES += \
        main.cpp \
        widget.cpp

HEADERS += \
        widget.h

FORMS += \
        widget.ui

# OpenCV configuration
# 设置变量OPENCV_DIR
OPENCV_DIR = D:/msys64/mingw64/

INCLUDEPATH += D:/msys64/mingw64/include/opencv4
LIBS += -L$$(OPENCV_DIR)/lib
LIBS += \
-lopencv_core \
-lopencv_highgui \
-lopencv_imgproc \
-lopencv_imgcodecs \
-lopencv_videoio \
-lopencv_calib3d \
-lopencv_flann \
-lopencv_features2d

# Default rules for deployment.
qnx: target.path = /tmp/$${TARGET}/bin
else: unix:!android: target.path = /opt/$${TARGET}/bin
!isEmpty(target.path): INSTALLS += target
