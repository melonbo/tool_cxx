#ifndef MAINWINDOW_H
#define MAINWINDOW_H

#include <QMainWindow>
#include <QtSerialPort/QSerialPort>
#include <QtSerialPort/QSerialPortInfo>
#include <QTimer>

namespace Ui {
class MainWindow;
}

class MainWindow : public QMainWindow
{
    Q_OBJECT

public:
    explicit MainWindow(QWidget *parent = nullptr);
    ~MainWindow();

private slots:
    void on_scanButton_clicked();
    void on_openButton_clicked();
    void on_sendButton_clicked();
    void on_stopButton_clicked();
    void sendNextDataLine();

private:
    Ui::MainWindow *ui;
    QSerialPort *serialPort;
    QTimer *sendTimer;
    int currentLineIndex;
    QStringList hexDataLines;
    bool isSending;
};

#endif // MAINWINDOW_H
