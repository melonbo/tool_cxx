TEMPLATE = app
CONFIG += console c++11
CONFIG -= app_bundle
CONFIG -= qt

#message("$$QMAKE_CXX")
#contains(QMAKE_CXX, g++) {
    message("x86")
    INCLUDEPATH += /usr/include/libxml2/
    LIBS += -L/usr/lib/x86_64-linux-gnu/ -lxml2 -L/usr/lib/x86_64-linux-gnu/ -lcurl-gnutls
#} else {
#    message("3288")
#    INCLUDEPATH += /home/sad/res/lib_rk3288/include /home/sad/res/lib_rk3288/libxml2/ /home/sad/res/lib_rk3288/
#    LIBS += -L/home/sad/res/lib_rk3288/arm-linux-gnueabihf/ -lxml2 -L/home/sad/res/lib_rk3288/arm-linux-gnueabihf/ -lcurl-gnutls
#}

SOURCES += main.cpp
