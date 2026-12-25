// MainWindow.h
#pragma once

#include <QMainWindow>
#include <QTimer>
#include "DeviceManager.h"
#include "VideoManager.h"

namespace Ui {
class MainWindow;
}

class QTreeWidgetItem;
class QLabel;
class VideoWidget;

class MainWindow : public QMainWindow {
    Q_OBJECT
    
public:
    explicit MainWindow(QWidget* parent = nullptr);
    ~MainWindow();
    
protected:
    void closeEvent(QCloseEvent* event) override;
    
private slots:
    // 菜单栏
    void onActionScanDevices();
    void onActionAddDevice();
    void onActionRemoveDevice();
    void onActionPreferences();
    void onActionExit();
    
    void onActionStartPlayback();
    void onActionStopPlayback();
    void onActionStartRecording();
    void onActionStopRecording();
    void onActionCaptureSnapshot();
    
    void onActionSingleLayout();
    void onActionFourLayout();
    void onActionNineLayout();
    void onActionSixteenLayout();
    void onActionAutoLayout();
    void onActionFullScreen();
    
    void onActionAbout();
    void onActionHelp();
    
    // 工具栏
    void onToolbarPlayClicked();
    void onToolbarStopClicked();
    void onToolbarRecordClicked();
    void onToolbarSnapshotClicked();
    void onToolbarPTZClicked();
    
    // 设备树
    void onDeviceTreeItemClicked(QTreeWidgetItem* item, int column);
    void onDeviceTreeContextMenu(const QPoint& pos);
    
    // 定时器
    void onStatusTimer();
    void onDeviceStatusTimer();
    
    // 设备管理器信号
    void onDeviceAdded(const DeviceInfo& device);
    void onDeviceRemoved(const std::string& deviceId);
    void onDeviceUpdated(const DeviceInfo& device);
    void onDeviceStatusChanged(const std::string& deviceId, bool online);
    
    // 视频管理器信号
    void onPlayerStarted(const std::string& deviceId);
    void onPlayerStopped(const std::string& deviceId);
    void onPlayerError(const std::string& deviceId, const std::string& error);
    void onLayoutChanged(LayoutType layout);
    
private:
    void setupUI();
    void setupConnections();
    void setupMenuBar();
    void setupToolBar();
    void setupStatusBar();
    void setupDeviceTree();
    void setupVideoLayout();
    
    void updateDeviceTree();
    void updateStatusBar();
    void updateVideoLayout();
    
    void playSelectedDevices();
    void stopSelectedDevices();
    
    void showDeviceProperties(const DeviceInfo& device);
    void showPTZControl(const std::string& deviceId);
    
    VideoWidget* getVideoWidget(int index) const;
    VideoWidget* getAvailableVideoWidget() const;
    
    Ui::MainWindow* ui;
    
    std::unique_ptr<DeviceManager> deviceManager_;
    std::unique_ptr<VideoManager> videoManager_;
    
    QTimer statusTimer_;
    QTimer deviceStatusTimer_;
    
    QLabel* statusLabel_;
    QLabel* fpsLabel_;
    QLabel* recordLabel_;
    
    std::map<std::string, QTreeWidgetItem*> deviceTreeItems_;
    std::map<std::string, VideoWidget*> deviceVideoWidgets_;
    
    bool fullScreen_ = false;
};