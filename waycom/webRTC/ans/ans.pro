TEMPLATE = app
CONFIG += console
CONFIG -= app_bundle
CONFIG -= qt

SOURCES += main.c \
    noise_suppression_xcore.cpp \
    webrtc_ns.cpp

HEADERS += \
    webrtc_ns.h \
    noise_suppression_xcore.h
