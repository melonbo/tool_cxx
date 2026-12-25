/********************************************************************************
** Form generated from reading UI file 'mainwindow.ui'
**
** Created by: Qt User Interface Compiler version 5.12.0
**
** WARNING! All changes made in this file will be lost when recompiling UI file!
********************************************************************************/

#ifndef UI_MAINWINDOW_H
#define UI_MAINWINDOW_H

#include <QtCore/QVariant>
#include <QtWidgets/QApplication>
#include <QtWidgets/QMainWindow>
#include <QtWidgets/QMenuBar>
#include <QtWidgets/QScrollArea>
#include <QtWidgets/QSplitter>
#include <QtWidgets/QStatusBar>
#include <QtWidgets/QVBoxLayout>
#include <QtWidgets/QWidget>

QT_BEGIN_NAMESPACE

class Ui_MainWindow
{
public:
    QWidget *centralwidget;
    QVBoxLayout *verticalLayout;
    QSplitter *splitter;
    QWidget *leftWidget;
    QVBoxLayout *leftWidgetLayout;
    QScrollArea *leftScrollArea;
    QWidget *leftScrollContent;
    QVBoxLayout *leftLayout;
    QWidget *rightWidget;
    QVBoxLayout *rightWidgetLayout;
    QScrollArea *rightScrollArea;
    QWidget *rightScrollContent;
    QVBoxLayout *rightLayout;
    QMenuBar *menubar;
    QStatusBar *statusbar;

    void setupUi(QMainWindow *MainWindow)
    {
        if (MainWindow->objectName().isEmpty())
            MainWindow->setObjectName(QString::fromUtf8("MainWindow"));
        MainWindow->resize(800, 600);
        centralwidget = new QWidget(MainWindow);
        centralwidget->setObjectName(QString::fromUtf8("centralwidget"));
        verticalLayout = new QVBoxLayout(centralwidget);
        verticalLayout->setObjectName(QString::fromUtf8("verticalLayout"));
        splitter = new QSplitter(centralwidget);
        splitter->setObjectName(QString::fromUtf8("splitter"));
        splitter->setOrientation(Qt::Horizontal);
        leftWidget = new QWidget(splitter);
        leftWidget->setObjectName(QString::fromUtf8("leftWidget"));
        leftWidgetLayout = new QVBoxLayout(leftWidget);
        leftWidgetLayout->setSpacing(0);
        leftWidgetLayout->setObjectName(QString::fromUtf8("leftWidgetLayout"));
        leftWidgetLayout->setContentsMargins(0, 0, 0, 0);
        leftScrollArea = new QScrollArea(leftWidget);
        leftScrollArea->setObjectName(QString::fromUtf8("leftScrollArea"));
        leftScrollArea->setWidgetResizable(true);
        leftScrollContent = new QWidget();
        leftScrollContent->setObjectName(QString::fromUtf8("leftScrollContent"));
        leftScrollContent->setGeometry(QRect(0, 0, 380, 545));
        leftLayout = new QVBoxLayout(leftScrollContent);
        leftLayout->setSpacing(10);
        leftLayout->setObjectName(QString::fromUtf8("leftLayout"));
        leftLayout->setContentsMargins(10, 10, 5, 10);
        leftScrollArea->setWidget(leftScrollContent);

        leftWidgetLayout->addWidget(leftScrollArea);

        splitter->addWidget(leftWidget);
        rightWidget = new QWidget(splitter);
        rightWidget->setObjectName(QString::fromUtf8("rightWidget"));
        rightWidgetLayout = new QVBoxLayout(rightWidget);
        rightWidgetLayout->setSpacing(0);
        rightWidgetLayout->setObjectName(QString::fromUtf8("rightWidgetLayout"));
        rightWidgetLayout->setContentsMargins(0, 0, 0, 0);
        rightScrollArea = new QScrollArea(rightWidget);
        rightScrollArea->setObjectName(QString::fromUtf8("rightScrollArea"));
        rightScrollArea->setWidgetResizable(true);
        rightScrollContent = new QWidget();
        rightScrollContent->setObjectName(QString::fromUtf8("rightScrollContent"));
        rightScrollContent->setGeometry(QRect(0, 0, 380, 545));
        rightLayout = new QVBoxLayout(rightScrollContent);
        rightLayout->setSpacing(10);
        rightLayout->setObjectName(QString::fromUtf8("rightLayout"));
        rightLayout->setContentsMargins(5, 10, 10, 10);
        rightScrollArea->setWidget(rightScrollContent);

        rightWidgetLayout->addWidget(rightScrollArea);

        splitter->addWidget(rightWidget);

        verticalLayout->addWidget(splitter);

        MainWindow->setCentralWidget(centralwidget);
        menubar = new QMenuBar(MainWindow);
        menubar->setObjectName(QString::fromUtf8("menubar"));
        menubar->setGeometry(QRect(0, 0, 800, 25));
        MainWindow->setMenuBar(menubar);
        statusbar = new QStatusBar(MainWindow);
        statusbar->setObjectName(QString::fromUtf8("statusbar"));
        MainWindow->setStatusBar(statusbar);

        retranslateUi(MainWindow);

        QMetaObject::connectSlotsByName(MainWindow);
    } // setupUi

    void retranslateUi(QMainWindow *MainWindow)
    {
        MainWindow->setWindowTitle(QApplication::translate("MainWindow", "MainWindow", nullptr));
    } // retranslateUi

};

namespace Ui {
    class MainWindow: public Ui_MainWindow {};
} // namespace Ui

QT_END_NAMESPACE

#endif // UI_MAINWINDOW_H
