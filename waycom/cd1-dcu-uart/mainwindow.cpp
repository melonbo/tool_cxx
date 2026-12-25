#include "mainwindow.h"
#include "ui_mainwindow.h"
#include <QMessageBox>
#include <QRegExp>

MainWindow::MainWindow(QWidget *parent) :
    QMainWindow(parent),
    ui(new Ui::MainWindow),
    serialPort(new QSerialPort(this)),
    sendTimer(new QTimer(this)),
    currentLineIndex(0),
    isSending(false)
{
    ui->setupUi(this);
    
    // Connect signals and slots
    connect(sendTimer, &QTimer::timeout, this, &MainWindow::sendNextDataLine);
    
    // Initial scan for serial ports
    on_scanButton_clicked();
}

MainWindow::~MainWindow()
{
    if (serialPort->isOpen()) {
        serialPort->close();
    }
    delete ui;
}

void MainWindow::on_scanButton_clicked()
{
    // Clear existing ports
    ui->portComboBox->clear();
    
    // Scan for available serial ports
    const QList<QSerialPortInfo> portInfos = QSerialPortInfo::availablePorts();
    
    for (const QSerialPortInfo &portInfo : portInfos) {
        ui->portComboBox->addItem(portInfo.portName());
    }
    
    ui->statusBar->showMessage(QString("Found %1 serial ports").arg(portInfos.size()));
}

void MainWindow::on_openButton_clicked()
{
    if (serialPort->isOpen()) {
        // Close the port
        serialPort->close();
        ui->openButton->setText("Open");
        ui->scanButton->setEnabled(true);
        ui->portComboBox->setEnabled(true);
        ui->statusBar->showMessage("Serial port closed");
    } else {
        // Open the port
        if (ui->portComboBox->currentText().isEmpty()) {
            QMessageBox::warning(this, "Warning", "Please select a serial port first");
            return;
        }
        
        serialPort->setPortName(ui->portComboBox->currentText());
        serialPort->setBaudRate(QSerialPort::Baud19200);
        serialPort->setDataBits(QSerialPort::Data8);
        serialPort->setStopBits(QSerialPort::OneStop); // Note: Qt doesn't support 0 stop bits, using OneStop as closest
        serialPort->setParity(QSerialPort::NoParity);
        serialPort->setFlowControl(QSerialPort::NoFlowControl);
        
        if (serialPort->open(QIODevice::WriteOnly)) {
            ui->openButton->setText("Close");
            ui->scanButton->setEnabled(false);
            ui->portComboBox->setEnabled(false);
            ui->statusBar->showMessage("Serial port opened successfully");
        } else {
            QMessageBox::critical(this, "Error", QString("Failed to open serial port: %1").arg(serialPort->errorString()));
        }
    }
}

void MainWindow::on_sendButton_clicked()
{
    if (!serialPort->isOpen()) {
        QMessageBox::warning(this, "Warning", "Please open a serial port first");
        return;
    }
    
    // Get and validate hex data
    QString hexData = ui->hexDataTextEdit->toPlainText();
    if (hexData.isEmpty()) {
        QMessageBox::warning(this, "Warning", "Please enter hex data to send");
        return;
    }
    
    hexDataLines = hexData.split('\n', QString::SkipEmptyParts);
    if (hexDataLines.isEmpty()) {
        QMessageBox::warning(this, "Warning", "Please enter valid hex data to send");
        return;
    }
    
    // Start sending
    currentLineIndex = 0;
    isSending = true;
    ui->sendButton->setEnabled(false);
    ui->stopButton->setEnabled(true);
    ui->hexDataTextEdit->setEnabled(false);
    
    // Send first line immediately
    sendNextDataLine();
    
    // Set timer for subsequent lines (100ms interval)
    sendTimer->start(100);
    
    ui->statusBar->showMessage("Started sending data");
}

void MainWindow::on_stopButton_clicked()
{
    isSending = false;
    sendTimer->stop();
    ui->sendButton->setEnabled(true);
    ui->stopButton->setEnabled(false);
    ui->hexDataTextEdit->setEnabled(true);
    ui->statusBar->showMessage("Stopped sending data");
}

void MainWindow::sendNextDataLine()
{
    if (!isSending || !serialPort->isOpen()) {
        return;
    }
    
    // Get current line and increment index
    QString line = hexDataLines[currentLineIndex].trimmed();
    currentLineIndex++;
    
    // Loop back to first line if we've reached the end
    if (currentLineIndex >= hexDataLines.size()) {
        currentLineIndex = 0;
    }
    
    // Skip empty lines
    if (line.isEmpty()) {
        return;
    }
    
    // Parse hex data
    QRegExp hexRegExp("([0-9A-Fa-f]{2})\s*");
    QByteArray data;
    int pos = 0;
    
    while ((pos = hexRegExp.indexIn(line, pos)) != -1) {
        bool ok;
        quint8 byte = hexRegExp.cap(1).toUInt(&ok, 16);
        if (ok) {
            data.append(byte);
        }
        pos += hexRegExp.matchedLength();
    }
    
    // Send data if valid
    if (!data.isEmpty()) {
        serialPort->write(data);
        serialPort->waitForBytesWritten(100);
        ui->statusBar->showMessage(QString("Sent: %1").arg(QString(data.toHex(' ').toUpper())));
    }
}
