#ifndef MAINWINDOW_H
#define MAINWINDOW_H

#include <QMainWindow>
#include <QLabel>
#include "devicePisc.h"
#include "deviceDcp.h"

namespace Ui {
class MainWindow;
}


class MainWindow : public QMainWindow
{
    Q_OBJECT

public:
    explicit MainWindow(QWidget *parent = 0);
    ~MainWindow();
    void initUI();
    void setStatusBar();
private:
    Ui::MainWindow *ui;
    DevicePisc *pisc;

private slots:
    void slot_show_pisc();
    void slot_show_dcp();
};

#endif // MAINWINDOW_H
