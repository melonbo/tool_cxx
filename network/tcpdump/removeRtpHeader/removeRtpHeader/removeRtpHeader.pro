TEMPLATE = app
CONFIG += console
CONFIG -= app_bundle
CONFIG -= qt

INCLUDEPATH += /home/sad/res/lib_gb28181/x86/lib_pcap/
LIBS += -L/home/sad/res/lib_gb28181/x86/lib_pcap/pcap -lpcap

SOURCES += main.c
