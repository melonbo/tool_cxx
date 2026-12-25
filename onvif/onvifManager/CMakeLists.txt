# CMakeLists.txt
cmake_minimum_required(VERSION 3.10)
project(ONVIFClient)

set(CMAKE_CXX_STANDARD 11)
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)
set(CMAKE_AUTOUIC ON)

# 查找Qt5
find_package(Qt5 REQUIRED COMPONENTS 
    Core 
    Gui 
    Widgets 
    Network 
    Sql
    Multimedia
    MultimediaWidgets
)

# 查找FFmpeg
find_package(PkgConfig REQUIRED)
pkg_check_modules(AVCODEC REQUIRED libavcodec)
pkg_check_modules(AVFORMAT REQUIRED libavformat)
pkg_check_modules(AVUTIL REQUIRED libavutil)
pkg_check_modules(SWSCALE REQUIRED libswscale)
pkg_check_modules(SWRESAMPLE REQUIRED libswresample)
pkg_check_modules(AVDEVICE REQUIRED libavdevice)
pkg_check_modules(AVFILTER REQUIRED libavfilter)

# 查找gSOAP
find_package(gSOAP REQUIRED)

# 包含目录
include_directories(
    ${Qt5Core_INCLUDE_DIRS}
    ${Qt5Gui_INCLUDE_DIRS}
    ${Qt5Widgets_INCLUDE_DIRS}
    ${Qt5Network_INCLUDE_DIRS}
    ${Qt5Sql_INCLUDE_DIRS}
    ${Qt5Multimedia_INCLUDE_DIRS}
    ${Qt5MultimediaWidgets_INCLUDE_DIRS}
    ${AVCODEC_INCLUDE_DIRS}
    ${AVFORMAT_INCLUDE_DIRS}
    ${AVUTIL_INCLUDE_DIRS}
    ${SWSCALE_INCLUDE_DIRS}
    ${SWRESAMPLE_INCLUDE_DIRS}
    ${AVDEVICE_INCLUDE_DIRS}
    ${AVFILTER_INCLUDE_DIRS}
    ${GSOAP_INCLUDE_DIRS}
    src
)

# 添加可执行文件
set(SOURCES
    src/main.cpp
    src/MainWindow.cpp
    src/MainWindow.ui
    src/DeviceManager.cpp
    src/ONVIFDiscoverer.cpp
    src/VideoManager.cpp
    src/VideoPlayer.cpp
    src/PTZController.cpp
    src/PTZDialog.cpp
    src/ConfigManager.cpp
    src/VideoWidget.cpp
)

set(HEADERS
    src/MainWindow.h
    src/DeviceManager.h
    src/ONVIFDiscoverer.h
    src/VideoManager.h
    src/VideoPlayer.h
    src/PTZController.h
    src/PTZDialog.h
    src/ConfigManager.h
    src/VideoWidget.h
    src/DeviceInfo.h
)

set(RESOURCES
    resources/icons.qrc
    resources/translations.qrc
)

qt5_wrap_cpp(MOC_SOURCES ${HEADERS})
qt5_wrap_ui(UI_SOURCES src/MainWindow.ui)
qt5_add_resources(RCC_SOURCES ${RESOURCES})

add_executable(onvif_client
    ${SOURCES}
    ${MOC_SOURCES}
    ${UI_SOURCES}
    ${RCC_SOURCES}
)

# 链接库
target_link_libraries(onvif_client
    Qt5::Core
    Qt5::Gui
    Qt5::Widgets
    Qt5::Network
    Qt5::Sql
    Qt5::Multimedia
    Qt5::MultimediaWidgets
    ${AVCODEC_LIBRARIES}
    ${AVFORMAT_LIBRARIES}
    ${AVUTIL_LIBRARIES}
    ${SWSCALE_LIBRARIES}
    ${SWRESAMPLE_LIBRARIES}
    ${AVDEVICE_LIBRARIES}
    ${AVFILTER_LIBRARIES}
    ${GSOAP_LIBRARIES}
    pthread
    dl
)

# 设置安装目标
install(TARGETS onvif_client
    RUNTIME DESTINATION bin
    BUNDLE DESTINATION .
)

# 安装资源文件
install(DIRECTORY resources/
    DESTINATION share/onvif-client
    FILES_MATCHING PATTERN "*.png"
    PATTERN "*.qrc" EXCLUDE
)

# 安装配置文件
install(FILES config/sample_config.ini
    DESTINATION share/onvif-client/config
    RENAME onvif_client.ini
)