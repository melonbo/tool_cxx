#include "mainwindow.h"
#include "ui_mainwindow.h"
#include <QDesktopWidget>
#include <QStatusBar>
#include <QDebug>
#include <QMessageBox>
#include <QDateTime>
#include <QPushButton>

MainWindow::MainWindow(QWidget *parent) :
    QMainWindow(parent),
    ui(new Ui::MainWindow)
{
    ui->setupUi(this);
    initUI();
}

MainWindow::~MainWindow()
{
    delete ui;
}

void MainWindow::initUI()
{
    QGridLayout *gridLayout = new QGridLayout();
    QWidget *centerWidget = new QWidget(this);
    this->setCentralWidget(centerWidget);

    QPushButton *ptn_Pisc = new QPushButton(this);
    ptn_Pisc->setText("PISC");
    ptn_Pisc->setFixedSize(100, 80);
    connect(ptn_Pisc, SIGNAL(clicked(bool)), this, SLOT(slot_show_pisc()));

    QPushButton *ptn_Dcp = new QPushButton(this);
    ptn_Dcp->setText("DCP");
    ptn_Dcp->setFixedSize(100, 80);
    connect(ptn_Dcp, SIGNAL(clicked(bool)), this, SLOT(slot_show_dcp()));

    gridLayout->setHorizontalSpacing(10);
    gridLayout->setVerticalSpacing(10);
    gridLayout->addWidget(ptn_Pisc, 0, 0);
    gridLayout->addWidget(ptn_Dcp, 0, 1);
    centerWidget->setLayout(gridLayout);

    this->setWindowTitle("NVR test");
}

void MainWindow::slot_show_pisc()
{
    DevicePisc *pisc = new DevicePisc();
    pisc->initUI();
    pisc->show();
}

void MainWindow::slot_show_dcp()
{
    DeviceDcp *dcp = new DeviceDcp();
    dcp->initUI();
    dcp->show();
}
