// MainWindow.cpp
#include "MainWindow.h"
#include "ui_MainWindow.h"
#include "VideoWidget.h"
#include <QMenu>
#include <QToolBar>
#include <QStatusBar>
#include <QTreeWidget>
#include <QMessageBox>
#include <QInputDialog>
#include <QFileDialog>

MainWindow::MainWindow(QWidget* parent)
    : QMainWindow(parent)
    , ui(new Ui::MainWindow)
    , deviceManager_(std::make_unique<DeviceManager>())
    , videoManager_(std::make_unique<VideoManager>()) {
    
    ui->setupUi(this);
    
    setupUI();
    setupConnections();
    
    // 初始化管理器
    if (!deviceManager_->initialize()) {
        QMessageBox::critical(this, tr("Error"), 
                            tr("Failed to initialize device manager"));
    }
    
    // 启动定时器
    statusTimer_.start(1000);  // 1秒更新一次状态
    deviceStatusTimer_.start(30000);  // 30秒更新一次设备状态
}

MainWindow::~MainWindow() {
    delete ui;
}

void MainWindow::setupUI() {
    setWindowTitle(tr("ONVIF视频监控客户端"));
    
    // 设置窗口大小
    resize(1280, 720);
    
    setupMenuBar();
    setupToolBar();
    setupStatusBar();
    setupDeviceTree();
    setupVideoLayout();
}

void MainWindow::setupMenuBar() {
    // 文件菜单
    QMenu* fileMenu = menuBar()->addMenu(tr("文件(&F)"));
    
    QAction* scanAction = fileMenu->addAction(tr("扫描设备(&S)"));
    scanAction->setShortcut(QKeySequence::Refresh);
    connect(scanAction, &QAction::triggered, this, &MainWindow::onActionScanDevices);
    
    QAction* addAction = fileMenu->addAction(tr("添加设备(&A)"));
    addAction->setShortcut(QKeySequence::New);
    connect(addAction, &QAction::triggered, this, &MainWindow::onActionAddDevice);
    
    QAction* removeAction = fileMenu->addAction(tr("删除设备(&R)"));
    removeAction->setShortcut(QKeySequence::Delete);
    connect(removeAction, &QAction::triggered, this, &MainWindow::onActionRemoveDevice);
    
    fileMenu->addSeparator();
    
    QAction* prefAction = fileMenu->addAction(tr("首选项(&P)..."));
    prefAction->setShortcut(QKeySequence::Preferences);
    connect(prefAction, &QAction::triggered, this, &MainWindow::onActionPreferences);
    
    fileMenu->addSeparator();
    
    QAction* exitAction = fileMenu->addAction(tr("退出(&X)"));
    exitAction->setShortcut(QKeySequence::Quit);
    connect(exitAction, &QAction::triggered, this, &MainWindow::onActionExit);
    
    // 播放菜单
    QMenu* playMenu = menuBar()->addMenu(tr("播放(&P)"));
    
    QAction* playAction = playMenu->addAction(tr("开始播放(&P)"));
    playAction->setShortcut(QKeySequence(Qt::Key_Space));
    connect(playAction, &QAction::triggered, this, &MainWindow::onActionStartPlayback);
    
    QAction* stopAction = playMenu->addAction(tr("停止播放(&S)"));
    stopAction->setShortcut(QKeySequence(Qt::Key_Escape));
    connect(stopAction, &QAction::triggered, this, &MainWindow::onActionStopPlayback);
    
    playMenu->addSeparator();
    
    QAction* recStartAction = playMenu->addAction(tr("开始录像(&R)"));
    recStartAction->setShortcut(Qt::CTRL | Qt::Key_R);
    connect(recStartAction, &QAction::triggered, this, &MainWindow::onActionStartRecording);
    
    QAction* recStopAction = playMenu->addAction(tr("停止录像(&T)"));
    recStopAction->setShortcut(Qt::CTRL | Qt::SHIFT | Qt::Key_R);
    connect(recStopAction, &QAction::triggered, this, &MainWindow::onActionStopRecording);
    
    QAction* snapAction = playMenu->addAction(tr("抓拍图片(&C)"));
    snapAction->setShortcut(Qt::CTRL | Qt::Key_C);
    connect(snapAction, &QAction::triggered, this, &MainWindow::onActionCaptureSnapshot);
    
    // 视图菜单
    QMenu* viewMenu = menuBar()->addMenu(tr("视图(&V)"));
    
    QActionGroup* layoutGroup = new QActionGroup(this);
    
    QAction* singleLayout = viewMenu->addAction(tr("单画面(&1)"));
    singleLayout->setCheckable(true);
    singleLayout->setActionGroup(layoutGroup);
    singleLayout->setShortcut(Qt::CTRL | Qt::Key_1);
    connect(singleLayout, &QAction::triggered, this, &MainWindow::onActionSingleLayout);
    
    QAction* fourLayout = viewMenu->addAction(tr("四画面(&4)"));
    fourLayout->setCheckable(true);
    fourLayout->setChecked(true);
    fourLayout->setActionGroup(layoutGroup);
    fourLayout->setShortcut(Qt::CTRL | Qt::Key_4);
    connect(fourLayout, &QAction::triggered, this, &MainWindow::onActionFourLayout);
    
    QAction* nineLayout = viewMenu->addAction(tr("九画面(&9)"));
    nineLayout->setCheckable(true);
    nineLayout->setActionGroup(layoutGroup);
    nineLayout->setShortcut(Qt::CTRL | Qt::Key_9);
    connect(nineLayout, &QAction::triggered, this, &MainWindow::onActionNineLayout);
    
    QAction* sixteenLayout = viewMenu->addAction(tr("十六画面(&6)"));
    sixteenLayout->setCheckable(true);
    sixteenLayout->setActionGroup(layoutGroup);
    sixteenLayout->setShortcut(Qt::CTRL | Qt::Key_6);
    connect(sixteenLayout, &QAction::triggered, this, &MainWindow::onActionSixteenLayout);
    
    QAction* autoLayout = viewMenu->addAction(tr("自动布局(&A)"));
    autoLayout->setCheckable(true);
    autoLayout->setActionGroup(layoutGroup);
    autoLayout->setShortcut(Qt::CTRL | Qt::Key_0);
    connect(autoLayout, &QAction::triggered, this, &MainWindow::onActionAutoLayout);
    
    viewMenu->addSeparator();
    
    QAction* fullScreenAction = viewMenu->addAction(tr("全屏(&F)"));
    fullScreenAction->setShortcut(QKeySequence::FullScreen);
    connect(fullScreenAction, &QAction::triggered, this, &MainWindow::onActionFullScreen);
    
    // 帮助菜单
    QMenu* helpMenu = menuBar()->addMenu(tr("帮助(&H)"));
    
    QAction* aboutAction = helpMenu->addAction(tr("关于(&A)..."));
    connect(aboutAction, &QAction::triggered, this, &MainWindow::onActionAbout);
    
    QAction* helpAction = helpMenu->addAction(tr("帮助(&H)"));
    helpAction->setShortcut(QKeySequence::HelpContents);
    connect(helpAction, &QAction::triggered, this, &MainWindow::onActionHelp);
}

void MainWindow::setupToolBar() {
    QToolBar* toolbar = addToolBar(tr("主工具栏"));
    toolbar->setMovable(false);
    
    // 设备操作
    QAction* scanAction = toolbar->addAction(QIcon(":/icons/scan.png"), tr("扫描"));
    connect(scanAction, &QAction::triggered, this, &MainWindow::onActionScanDevices);
    
    QAction* addAction = toolbar->addAction(QIcon(":/icons/add.png"), tr("添加"));
    connect(addAction, &QAction::triggered, this, &MainWindow::onActionAddDevice);
    
    QAction* removeAction = toolbar->addAction(QIcon(":/icons/remove.png"), tr("删除"));
    connect(removeAction, &QAction::triggered, this, &MainWindow::onActionRemoveDevice);
    
    toolbar->addSeparator();
    
    // 播放控制
    QAction* playAction = toolbar->addAction(QIcon(":/icons/play.png"), tr("播放"));
    connect(playAction, &QAction::triggered, this, &MainWindow::onToolbarPlayClicked);
    
    QAction* stopAction = toolbar->addAction(QIcon(":/icons/stop.png"), tr("停止"));
    connect(stopAction, &QAction::triggered, this, &MainWindow::onToolbarStopClicked);
    
    toolbar->addSeparator();
    
    // 录像控制
    QAction* recordAction = toolbar->addAction(QIcon(":/icons/record.png"), tr("录像"));
    connect(recordAction, &QAction::triggered, this, &MainWindow::onToolbarRecordClicked);
    
    QAction* snapshotAction = toolbar->addAction(QIcon(":/icons/camera.png"), tr("抓拍"));
    connect(snapshotAction, &QAction::triggered, this, &MainWindow::onToolbarSnapshotClicked);
    
    toolbar->addSeparator();
    
    // PTZ控制
    QAction* ptzAction = toolbar->addAction(QIcon(":/icons/ptz.png"), tr("云台"));
    connect(ptzAction, &QAction::triggered, this, &MainWindow::onToolbarPTZClicked);
}

void MainWindow::setupStatusBar() {
    statusLabel_ = new QLabel(tr("就绪"));
    statusBar()->addWidget(statusLabel_);
    
    fpsLabel_ = new QLabel("FPS: 0");
    statusBar()->addPermanentWidget(fpsLabel_);
    
    recordLabel_ = new QLabel(tr("录像: 停止"));
    statusBar()->addPermanentWidget(recordLabel_);
    
    QLabel* timeLabel = new QLabel();
    timeLabel->setFrameStyle(QFrame::Panel | QFrame::Sunken);
    statusBar()->addPermanentWidget(timeLabel);
    
    // 更新时间显示
    QTimer* timer = new QTimer(this);
    connect(timer, &QTimer::timeout, [timeLabel]() {
        timeLabel->setText(QDateTime::currentDateTime().toString("yyyy-MM-dd hh:mm:ss"));
    });
    timer->start(1000);
}

void MainWindow::setupDeviceTree() {
    ui->deviceTree->setHeaderLabels({tr("设备名称"), tr("IP地址"), tr("状态"), tr("型号")});
    ui->deviceTree->setContextMenuPolicy(Qt::CustomContextMenu);
    
    // 设置列宽
    ui->deviceTree->setColumnWidth(0, 200);
    ui->deviceTree->setColumnWidth(1, 120);
    ui->deviceTree->setColumnWidth(2, 80);
    ui->deviceTree->setColumnWidth(3, 150);
    
    // 添加根节点
    QTreeWidgetItem* onlineRoot = new QTreeWidgetItem(ui->deviceTree, 
        {tr("在线设备"), "", "", ""});
    onlineRoot->setIcon(0, QIcon(":/icons/online.png"));
    
    QTreeWidgetItem* offlineRoot = new QTreeWidgetItem(ui->deviceTree,
        {tr("离线设备"), "", "", ""});
    offlineRoot->setIcon(0, QIcon(":/icons/offline.png"));
    
    ui->deviceTree->expandAll();
}

void MainWindow::setupVideoLayout() {
    // 创建4画面布局
    for (int i = 0; i < 4; i++) {
        VideoWidget* videoWidget = new VideoWidget(ui->videoContainer);
        videoWidget->setIndex(i);
        videoWidget->setVisible(false);
        ui->videoLayout->addWidget(videoWidget, i / 2, i % 2);
        
        // 连接双击信号
        connect(videoWidget, &VideoWidget::doubleClicked, [this, i]() {
            if (videoManager_->getLayout() == LayoutType::Four) {
                videoManager_->setLayout(LayoutType::Single);
                // 只显示当前窗口
                for (int j = 0; j < 4; j++) {
                    VideoWidget* widget = getVideoWidget(j);
                    if (widget) {
                        widget->setVisible(j == i);
                    }
                }
            } else {
                videoManager_->setLayout(LayoutType::Four);
                // 显示所有窗口
                for (int j = 0; j < 4; j++) {
                    VideoWidget* widget = getVideoWidget(j);
                    if (widget) {
                        widget->setVisible(true);
                    }
                }
            }
        });
    }
}

void MainWindow::setupConnections() {
    // 连接设备管理器信号
    connect(deviceManager_.get(), &DeviceManager::deviceAdded,
            this, &MainWindow::onDeviceAdded);
    connect(deviceManager_.get(), &DeviceManager::deviceRemoved,
            this, &MainWindow::onDeviceRemoved);
    connect(deviceManager_.get(), &DeviceManager::deviceUpdated,
            this, &MainWindow::onDeviceUpdated);
    connect(deviceManager_.get(), &DeviceManager::deviceStatusChanged,
            this, &MainWindow::onDeviceStatusChanged);
    
    // 连接视频管理器信号
    connect(videoManager_.get(), &VideoManager::playerStarted,
            this, &MainWindow::onPlayerStarted);
    connect(videoManager_.get(), &VideoManager::playerStopped,
            this, &MainWindow::onPlayerStopped);
    connect(videoManager_.get(), &VideoManager::playerError,
            this, &MainWindow::onPlayerError);
    connect(videoManager_.get(), &VideoManager::layoutChanged,
            this, &MainWindow::onLayoutChanged);
    
    // 连接定时器
    connect(&statusTimer_, &QTimer::timeout, this, &MainWindow::onStatusTimer);
    connect(&deviceStatusTimer_, &QTimer::timeout, this, &MainWindow::onDeviceStatusTimer);
    
    // 连接设备树信号
    connect(ui->deviceTree, &QTreeWidget::itemClicked,
            this, &MainWindow::onDeviceTreeItemClicked);
    connect(ui->deviceTree, &QTreeWidget::customContextMenuRequested,
            this, &MainWindow::onDeviceTreeContextMenu);
}

void MainWindow::onActionScanDevices() {
    statusLabel_->setText(tr("正在扫描网络设备..."));
    deviceManager_->scanNetwork();
}

void MainWindow::onActionAddDevice() {
    bool ok;
    QString ip = QInputDialog::getText(this, tr("添加设备"),
                                       tr("请输入设备IP地址:"), 
                                       QLineEdit::Normal, "", &ok);
    
    if (ok && !ip.isEmpty()) {
        QString username = QInputDialog::getText(this, tr("用户名"),
                                                tr("请输入用户名:"), 
                                                QLineEdit::Normal, "admin", &ok);
        
        QString password;
        if (ok) {
            password = QInputDialog::getText(this, tr("密码"),
                                            tr("请输入密码:"), 
                                            QLineEdit::Password, "", &ok);
        }
        
        if (ok) {
            DeviceInfo device;
            device.ip = ip.toStdString();
            device.username = username.toStdString();
            device.password = password.toStdString();
            device.name = ip.toStdString();
            
            if (deviceManager_->addDevice(device)) {
                QMessageBox::information(this, tr("成功"), 
                                       tr("设备添加成功"));
            } else {
                QMessageBox::warning(this, tr("错误"),
                                   tr("设备添加失败，请检查IP地址和认证信息"));
            }
        }
    }
}

void MainWindow::onDeviceAdded(const DeviceInfo& device) {
    updateDeviceTree();
    statusLabel_->setText(tr("发现新设备: ") + QString::fromStdString(device.name));
}

void MainWindow::onDeviceStatusChanged(const std::string& deviceId, bool online) {
    updateDeviceTree();
    
    auto it = deviceTreeItems_.find(deviceId);
    if (it != deviceTreeItems_.end()) {
        QTreeWidgetItem* item = it->second;
        item->setText(2, online ? tr("在线") : tr("离线"));
        item->setIcon(0, QIcon(online ? ":/icons/online.png" : ":/icons/offline.png"));
    }
}

void MainWindow::updateDeviceTree() {
    // 清空现有项
    for (auto& pair : deviceTreeItems_) {
        delete pair.second;
    }
    deviceTreeItems_.clear();
    
    // 获取设备列表
    auto devices = deviceManager_->getAllDevices();
    
    // 获取根节点
    QTreeWidgetItem* onlineRoot = ui->deviceTree->topLevelItem(0);
    QTreeWidgetItem* offlineRoot = ui->deviceTree->topLevelItem(1);
    
    onlineRoot->takeChildren();
    offlineRoot->takeChildren();
    
    // 添加设备
    for (const auto& device : devices) {
        std::string deviceId = deviceManager_->generateDeviceId(device);
        
        QTreeWidgetItem* item = new QTreeWidgetItem();
        item->setText(0, QString::fromStdString(device.name));
        item->setText(1, QString::fromStdString(device.ip));
        item->setText(2, device.online ? tr("在线") : tr("离线"));
        item->setText(3, QString::fromStdString(device.model));
        
        // 存储设备ID到自定义数据
        item->setData(0, Qt::UserRole, QString::fromStdString(deviceId));
        
        // 设置图标
        item->setIcon(0, QIcon(device.online ? ":/icons/online.png" : ":/icons/offline.png"));
        
        if (device.online) {
            onlineRoot->addChild(item);
        } else {
            offlineRoot->addChild(item);
        }
        
        deviceTreeItems_[deviceId] = item;
    }
    
    ui->deviceTree->expandAll();
}

void MainWindow::onToolbarPlayClicked() {
    playSelectedDevices();
}

void MainWindow::playSelectedDevices() {
    QList<QTreeWidgetItem*> selectedItems = ui->deviceTree->selectedItems();
    
    for (QTreeWidgetItem* item : selectedItems) {
        // 跳过根节点
        if (item->parent() == nullptr) {
            continue;
        }
        
        QString deviceId = item->data(0, Qt::UserRole).toString();
        
        if (!deviceId.isEmpty()) {
            DeviceInfo device = deviceManager_->getDevice(deviceId.toStdString());
            
            if (device.online && !device.profiles.empty()) {
                // 查找可用的视频窗口
                VideoWidget* videoWidget = getAvailableVideoWidget();
                if (videoWidget) {
                    // 设置窗口设备
                    videoWidget->setDevice(device);
                    videoWidget->setVisible(true);
                    
                    // 开始播放
                    if (videoManager_->play(deviceId.toStdString())) {
                        // 关联窗口和播放器
                        deviceVideoWidgets_[deviceId.toStdString()] = videoWidget;
                        
                        // 设置窗口句柄
                        videoManager_->setVideoWindow(deviceId.toStdString(), 
                                                     videoWidget->getWindowHandle());
                    }
                } else {
                    QMessageBox::warning(this, tr("错误"),
                                       tr("已达到最大播放通道数"));
                    break;
                }
            } else {
                QMessageBox::warning(this, tr("错误"),
                                   tr("设备离线或无可用视频流"));
            }
        }
    }
}

VideoWidget* MainWindow::getAvailableVideoWidget() const {
    // 根据当前布局获取最大通道数
    int maxChannels = static_cast<int>(videoManager_->getLayout());
    if (maxChannels == 0) {  // Auto layout
        maxChannels = 16;
    }
    
    for (int i = 0; i < maxChannels; i++) {
        VideoWidget* widget = getVideoWidget(i);
        if (widget && !widget->hasDevice()) {
            return widget;
        }
    }
    
    return nullptr;
}

void MainWindow::onLayoutChanged(LayoutType layout) {
    updateVideoLayout();
    
    // 更新菜单选中状态
    QList<QAction*> actions = menuBar()->actions();
    for (QAction* action : actions) {
        if (action->text().contains("视图")) {
            QMenu* menu = action->menu();
            if (menu) {
                for (QAction* layoutAction : menu->actions()) {
                    if (layoutAction->isCheckable()) {
                        if ((layout == LayoutType::Single && layoutAction->text().contains("单画面")) ||
                            (layout == LayoutType::Four && layoutAction->text().contains("四画面")) ||
                            (layout == LayoutType::Nine && layoutAction->text().contains("九画面")) ||
                            (layout == LayoutType::Sixteen && layoutAction->text().contains("十六画面")) ||
                            (layout == LayoutType::Auto && layoutAction->text().contains("自动"))) {
                            layoutAction->setChecked(true);
                        }
                    }
                }
            }
        }
    }
}

void MainWindow::updateVideoLayout() {
    LayoutType layout = videoManager_->getLayout();
    int maxChannels = static_cast<int>(layout);
    
    if (layout == LayoutType::Auto) {
        // 自动布局：根据当前播放的设备数确定布局
        int playingCount = deviceVideoWidgets_.size();
        if (playingCount <= 1) maxChannels = 1;
        else if (playingCount <= 4) maxChannels = 4;
        else if (playingCount <= 9) maxChannels = 9;
        else maxChannels = 16;
    }
    
    // 重新排列视频窗口
    int rows = static_cast<int>(std::sqrt(maxChannels));
    int cols = (maxChannels + rows - 1) / rows;
    
    // 清除布局
    QLayoutItem* item;
    while ((item = ui->videoLayout->takeAt(0)) != nullptr) {
        delete item;
    }
    
    // 重新创建布局
    for (int i = 0; i < maxChannels; i++) {
        VideoWidget* widget = getVideoWidget(i);
        if (!widget) {
            widget = new VideoWidget(ui->videoContainer);
            widget->setIndex(i);
            
            // 连接双击信号
            connect(widget, &VideoWidget::doubleClicked, [this, i, maxChannels]() {
                onVideoWidgetDoubleClicked(i, maxChannels);
            });
        }
        
        ui->videoLayout->addWidget(widget, i / cols, i % cols);
        widget->setVisible(i < deviceVideoWidgets_.size());
    }
    
    // 隐藏多余的窗口
    for (int i = maxChannels; i < 16; i++) {
        VideoWidget* widget = getVideoWidget(i);
        if (widget) {
            widget->setVisible(false);
        }
    }
}

void MainWindow::onVideoWidgetDoubleClicked(int widgetIndex, int maxChannels) {
    if (maxChannels > 1) {
        // 切换到单画面模式
        videoManager_->setLayout(LayoutType::Single);
        
        // 只显示当前窗口
        for (int i = 0; i < 16; i++) {
            VideoWidget* widget = getVideoWidget(i);
            if (widget) {
                widget->setVisible(i == widgetIndex);
            }
        }
    } else {
        // 切换回原来的布局
        videoManager_->setLayout(LayoutType::Four);
    }
}

void MainWindow::onStatusTimer() {
    // 更新FPS显示
    auto playerInfos = videoManager_->getAllPlayerInfo();
    int totalFPS = 0;
    int recordingCount = 0;
    
    for (const auto& info : playerInfos) {
        totalFPS += static_cast<int>(info.fps);
        if (info.isRecording) {
            recordingCount++;
        }
    }
    
    fpsLabel_->setText(QString("FPS: %1").arg(totalFPS));
    
    if (recordingCount > 0) {
        recordLabel_->setText(QString(tr("录像中: %1路")).arg(recordingCount));
        recordLabel_->setStyleSheet("color: red; font-weight: bold;");
    } else {
        recordLabel_->setText(tr("录像: 停止"));
        recordLabel_->setStyleSheet("");
    }
}

void MainWindow::closeEvent(QCloseEvent* event) {
    // 停止所有播放
    videoManager_->stopAll();
    
    // 保存配置
    // TODO: 保存窗口位置、大小等配置
    
    QMainWindow::closeEvent(event);
}