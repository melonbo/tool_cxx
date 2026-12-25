// PTZDialog.cpp
#include "PTZDialog.h"
#include "ui_PTZDialog.h"
#include <QToolButton>
#include <QGridLayout>
#include <QGroupBox>
#include <QLabel>
#include <QComboBox>
#include <QPushButton>
#include <QSlider>
#include <QTimer>
#include <QMessageBox>

PTZDialog::PTZDialog(const DeviceInfo& device, QWidget* parent)
    : QDialog(parent)
    , ui(new Ui::PTZDialog)
    , device_(device)
    , ptzController_(std::make_unique<PTZController>()) {
    
    ui->setupUi(this);
    
    setWindowTitle(QString::fromStdString(device.name) + " - 云台控制");
    setWindowFlags(windowFlags() & ~Qt::WindowContextHelpButtonHint);
    
    setupUI();
    
    // 初始化PTZ控制器
    if (!ptzController_->initialize(device)) {
        QMessageBox::warning(this, tr("警告"), 
                           tr("云台控制器初始化失败，设备可能不支持PTZ功能"));
    } else {
        updatePresetList();
        positionTimer_->start(1000);  // 每秒更新一次位置
    }
}

PTZDialog::~PTZDialog() {
    delete ui;
}

void PTZDialog::setupUI() {
    // 创建方向控制按钮
    setupPTZButtons();
    
    // 速度控制
    QGroupBox* speedGroup = new QGroupBox(tr("控制速度"), this);
    QVBoxLayout* speedLayout = new QVBoxLayout(speedGroup);
    
    speedSlider_ = new QSlider(Qt::Horizontal, this);
    speedSlider_->setRange(10, 100);
    speedSlider_->setValue(50);
    speedSlider_->setTickInterval(10);
    speedSlider_->setTickPosition(QSlider::TicksBelow);
    
    connect(speedSlider_, &QSlider::valueChanged, this, &PTZDialog::onSpeedChanged);
    
    QLabel* speedLabel = new QLabel(tr("慢                    快"), this);
    speedLabel->setAlignment(Qt::AlignCenter);
    
    speedLayout->addWidget(speedSlider_);
    speedLayout->addWidget(speedLabel);
    
    // 预置点控制
    QGroupBox* presetGroup = new QGroupBox(tr("预置点"), this);
    QGridLayout* presetLayout = new QGridLayout(presetGroup);
    
    presetCombo_ = new QComboBox(this);
    presetLayout->addWidget(presetCombo_, 0, 0, 1, 3);
    
    QPushButton* gotoBtn = new QPushButton(tr("转到"), this);
    QPushButton* setBtn = new QPushButton(tr("设置"), this);
    QPushButton* removeBtn = new QPushButton(tr("删除"), this);
    
    presetLayout->addWidget(gotoBtn, 1, 0);
    presetLayout->addWidget(setBtn, 1, 1);
    presetLayout->addWidget(removeBtn, 1, 2);
    
    connect(gotoBtn, &QPushButton::clicked, this, &PTZDialog::onGotoPresetClicked);
    connect(setBtn, &QPushButton::clicked, this, &PTZDialog::onSetPresetClicked);
    connect(removeBtn, &QPushButton::clicked, this, &PTZDialog::onRemovePresetClicked);
    
    // 当前位置显示
    QGroupBox* positionGroup = new QGroupBox(tr("当前位置"), this);
    QGridLayout* positionLayout = new QGridLayout(positionGroup);
    
    QLabel* panLabel = new QLabel(tr("水平:"), this);
    QLabel* tiltLabel = new QLabel(tr("垂直:"), this);
    QLabel* zoomLabel = new QLabel(tr("缩放:"), this);
    
    QLabel* panValue = new QLabel("0.00", this);
    QLabel* tiltValue = new QLabel("0.00", this);
    QLabel* zoomValue = new QLabel("0.00", this);
    
    positionLayout->addWidget(panLabel, 0, 0);
    positionLayout->addWidget(panValue, 0, 1);
    positionLayout->addWidget(tiltLabel, 1, 0);
    positionLayout->addWidget(tiltValue, 1, 1);
    positionLayout->addWidget(zoomLabel, 2, 0);
    positionLayout->addWidget(zoomValue, 2, 1);
    
    // 添加到主布局
    QGridLayout* mainLayout = new QGridLayout(this);
    
    // 方向控制区域
    QWidget* directionWidget = new QWidget(this);
    QGridLayout* directionLayout = new QGridLayout(directionWidget);
    
    // 添加上下左右按钮
    directionLayout->addWidget(moveButtons_[PTZDirection::UpLeft], 0, 0);
    directionLayout->addWidget(moveButtons_[PTZDirection::Up], 0, 1);
    directionLayout->addWidget(moveButtons_[PTZDirection::UpRight], 0, 2);
    
    directionLayout->addWidget(moveButtons_[PTZDirection::Left], 1, 0);
    directionLayout->addWidget(moveButtons_[PTZDirection::Stop], 1, 1);
    directionLayout->addWidget(moveButtons_[PTZDirection::Right], 1, 2);
    
    directionLayout->addWidget(moveButtons_[PTZDirection::DownLeft], 2, 0);
    directionLayout->addWidget(moveButtons_[PTZDirection::Down], 2, 1);
    directionLayout->addWidget(moveButtons_[PTZDirection::DownRight], 2, 2);
    
    // 缩放控制
    QToolButton* zoomInBtn = new QToolButton(this);
    zoomInBtn->setText("+");
    zoomInBtn->setFixedSize(40, 40);
    zoomInBtn->setAutoRepeat(true);
    zoomInBtn->setAutoRepeatDelay(300);
    zoomInBtn->setAutoRepeatInterval(100);
    
    QToolButton* zoomOutBtn = new QToolButton(this);
    zoomOutBtn->setText("-");
    zoomOutBtn->setFixedSize(40, 40);
    zoomOutBtn->setAutoRepeat(true);
    zoomOutBtn->setAutoRepeatDelay(300);
    zoomOutBtn->setAutoRepeatInterval(100);
    
    connect(zoomInBtn, &QToolButton::pressed, this, &PTZDialog::onZoomInPressed);
    connect(zoomOutBtn, &QToolButton::pressed, this, &PTZDialog::onZoomOutPressed);
    connect(zoomInBtn, &QToolButton::released, this, &PTZDialog::onZoomReleased);
    connect(zoomOutBtn, &QToolButton::released, this, &PTZDialog::onZoomReleased);
    
    directionLayout->addWidget(zoomInBtn, 0, 3);
    directionLayout->addWidget(zoomOutBtn, 2, 3);
    
    mainLayout->addWidget(directionWidget, 0, 0, 3, 2);
    mainLayout->addWidget(speedGroup, 3, 0, 1, 2);
    mainLayout->addWidget(presetGroup, 0, 2, 2, 1);
    mainLayout->addWidget(positionGroup, 2, 2, 2, 1);
    
    // 位置更新定时器
    positionTimer_ = new QTimer(this);
    connect(positionTimer_, &QTimer::timeout, this, &PTZDialog::onUpdatePosition);
}

void PTZDialog::setupPTZButtons() {
    // 创建8个方向的按钮
    QList<PTZDirection> directions = {
        PTZDirection::UpLeft, PTZDirection::Up, PTZDirection::UpRight,
        PTZDirection::Left, PTZDirection::Stop, PTZDirection::Right,
        PTZDirection::DownLeft, PTZDirection::Down, PTZDirection::DownRight
    };
    
    QList<QString> buttonTexts = {
        "↖", "↑", "↗",
        "←", "●", "→",
        "↙", "↓", "↘"
    };
    
    for (int i = 0; i < directions.size(); i++) {
        QToolButton* button = new QToolButton(this);
        button->setText(buttonTexts[i]);
        button->setFixedSize(40, 40);
        button->setAutoRepeat(true);
        button->setAutoRepeatDelay(300);
        button->setAutoRepeatInterval(100);
        
        if (directions[i] == PTZDirection::Stop) {
            button->setStyleSheet("QToolButton { background-color: #ff6666; }");
        }
        
        connect(button, &QToolButton::pressed, 
                [this, direction = directions[i]]() { onMoveButtonPressed(direction); });
        connect(button, &QToolButton::released, 
                this, &PTZDialog::onMoveButtonReleased);
        
        moveButtons_[directions[i]] = button;
    }
}

void PTZDialog::onMoveButtonPressed(PTZDirection direction) {
    if (ptzController_) {
        ptzController_->move(direction, moveSpeed_);
    }
}

void PTZDialog::onMoveButtonReleased() {
    if (ptzController_) {
        ptzController_->stop();
    }
}

void PTZDialog::onSpeedChanged(int value) {
    moveSpeed_ = value / 100.0f;
    zoomSpeed_ = value / 100.0f;
}

void PTZDialog::updatePresetList() {
    if (!ptzController_) {
        return;
    }
    
    presetCombo_->clear();
    
    auto presets = ptzController_->getPresets();
    for (const auto& preset : presets) {
        QString displayText = QString::fromStdString(preset.second);
        if (displayText.isEmpty()) {
            displayText = QString::fromStdString(preset.first);
        }
        presetCombo_->addItem(displayText, QString::fromStdString(preset.first));
    }
}

void PTZDialog::onGotoPresetClicked() {
    int index = presetCombo_->currentIndex();
    if (index >= 0 && ptzController_) {
        QString presetToken = presetCombo_->itemData(index).toString();
        ptzController_->gotoPreset(presetToken.toStdString());
    }
}

void PTZDialog::onUpdatePosition() {
    if (ptzController_) {
        float pan, tilt, zoom;
        if (ptzController_->getPosition(pan, tilt, zoom)) {
            currentPan_ = pan;
            currentTilt_ = tilt;
            currentZoom_ = zoom;
            updatePositionDisplay();
        }
    }
}