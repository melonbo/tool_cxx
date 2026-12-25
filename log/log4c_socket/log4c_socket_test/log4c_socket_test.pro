TEMPLATE = app
CONFIG += console c++11
CONFIG -= app_bundle
CONFIG -= qt
INCLUDEPATH += ../
LIBS += -L/home/sad/res/log4cplus-1.2.1-arm/lib/ -llog4cplus
QMAKE_CXXFLAGS += -pthread
LIBS += -pthread
SOURCES += main.cpp \
    ../log/Log4c.cpp \
    ../log/LogServer.cpp

HEADERS += \
    ../log/Log4c.h \
    ../log/LogServer.h
