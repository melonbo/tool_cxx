// PTZDialog.h
#pragma once

#include <QDialog>
#include "DeviceInfo.h"
#include "PTZController.h"

namespace Ui {
class PTZDialog;
}

class QToolButton;
class QComboBox;
class QSlider;

class PTZDialog : public QDialog {
    Q_OBJECT
    
public:
    explicit PTZDialog(const DeviceInfo& device, QWidget* parent = nullptr);
    ~PTZDialog();
    
private slots:
    void onMoveButtonPressed(PTZDirection direction);
    void onMoveButtonReleased();
    
    void onZoomInPressed();
    void onZoomOutPressed();
    void onZoomReleased();
    
    void onSpeedChanged(int value);
    
    void onPresetComboChanged(int index);
    void onGotoPresetClicked();
    void onSetPresetClicked();
    void onRemovePresetClicked();
    
    void onUpdatePosition();
    
private:
    void setupUI();
    void setupPTZButtons();
    void updatePresetList();
    void updatePositionDisplay();
    
    Ui::PTZDialog* ui;
    
    DeviceInfo device_;
    std::unique_ptr<PTZController> ptzController_;
    
    QMap<PTZDirection, QToolButton*> moveButtons_;
    QComboBox* presetCombo_;
    QSlider* speedSlider_;
    
    QTimer* positionTimer_;
    float currentPan_ = 0.0f;
    float currentTilt_ = 0.0f;
    float currentZoom_ = 0.0f;
    
    float moveSpeed_ = 0.5f;
    float zoomSpeed_ = 0.5f;
};