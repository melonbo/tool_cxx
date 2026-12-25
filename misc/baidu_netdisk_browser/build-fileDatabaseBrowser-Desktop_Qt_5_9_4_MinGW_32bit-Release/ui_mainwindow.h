/********************************************************************************
** Form generated from reading UI file 'mainwindow.ui'
**
** Created by: Qt User Interface Compiler version 5.9.4
**
** WARNING! All changes made in this file will be lost when recompiling UI file!
********************************************************************************/

#ifndef UI_MAINWINDOW_H
#define UI_MAINWINDOW_H

#include <QtCore/QVariant>
#include <QtWidgets/QAction>
#include <QtWidgets/QApplication>
#include <QtWidgets/QButtonGroup>
#include <QtWidgets/QHBoxLayout>
#include <QtWidgets/QHeaderView>
#include <QtWidgets/QLabel>
#include <QtWidgets/QMainWindow>
#include <QtWidgets/QMenuBar>
#include <QtWidgets/QPushButton>
#include <QtWidgets/QStatusBar>
#include <QtWidgets/QTableWidget>
#include <QtWidgets/QToolBar>
#include <QtWidgets/QVBoxLayout>
#include <QtWidgets/QWidget>

QT_BEGIN_NAMESPACE

class Ui_MainWindow
{
public:
    QWidget *centralWidget;
    QWidget *widget;
    QVBoxLayout *verticalLayout;
    QHBoxLayout *horizontalLayout;
    QLabel *label_2;
    QLabel *label_path;
    QPushButton *pushButton_up_catalog;
    QPushButton *pushButton_update;
    QHBoxLayout *horizontalLayout_3;
    QTableWidget *tableWidget;
    QMenuBar *menuBar;
    QToolBar *mainToolBar;
    QStatusBar *statusBar;

    void setupUi(QMainWindow *MainWindow)
    {
        if (MainWindow->objectName().isEmpty())
            MainWindow->setObjectName(QStringLiteral("MainWindow"));
        MainWindow->resize(600, 400);
        centralWidget = new QWidget(MainWindow);
        centralWidget->setObjectName(QStringLiteral("centralWidget"));
        widget = new QWidget(centralWidget);
        widget->setObjectName(QStringLiteral("widget"));
        widget->setGeometry(QRect(30, 11, 258, 241));
        verticalLayout = new QVBoxLayout(widget);
        verticalLayout->setSpacing(6);
        verticalLayout->setContentsMargins(11, 11, 11, 11);
        verticalLayout->setObjectName(QStringLiteral("verticalLayout"));
        verticalLayout->setContentsMargins(0, 0, 0, 0);
        horizontalLayout = new QHBoxLayout();
        horizontalLayout->setSpacing(6);
        horizontalLayout->setObjectName(QStringLiteral("horizontalLayout"));
        label_2 = new QLabel(widget);
        label_2->setObjectName(QStringLiteral("label_2"));
        QSizePolicy sizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
        sizePolicy.setHorizontalStretch(0);
        sizePolicy.setVerticalStretch(0);
        sizePolicy.setHeightForWidth(label_2->sizePolicy().hasHeightForWidth());
        label_2->setSizePolicy(sizePolicy);

        horizontalLayout->addWidget(label_2);

        label_path = new QLabel(widget);
        label_path->setObjectName(QStringLiteral("label_path"));
        label_path->setFrameShape(QFrame::Box);

        horizontalLayout->addWidget(label_path);

        pushButton_up_catalog = new QPushButton(widget);
        pushButton_up_catalog->setObjectName(QStringLiteral("pushButton_up_catalog"));
        QSizePolicy sizePolicy1(QSizePolicy::Minimum, QSizePolicy::Fixed);
        sizePolicy1.setHorizontalStretch(0);
        sizePolicy1.setVerticalStretch(0);
        sizePolicy1.setHeightForWidth(pushButton_up_catalog->sizePolicy().hasHeightForWidth());
        pushButton_up_catalog->setSizePolicy(sizePolicy1);
        pushButton_up_catalog->setMinimumSize(QSize(50, 0));

        horizontalLayout->addWidget(pushButton_up_catalog);

        pushButton_update = new QPushButton(widget);
        pushButton_update->setObjectName(QStringLiteral("pushButton_update"));
        sizePolicy1.setHeightForWidth(pushButton_update->sizePolicy().hasHeightForWidth());
        pushButton_update->setSizePolicy(sizePolicy1);
        pushButton_update->setMinimumSize(QSize(50, 0));

        horizontalLayout->addWidget(pushButton_update);

        horizontalLayout->setStretch(0, 1);
        horizontalLayout->setStretch(1, 9);
        horizontalLayout->setStretch(2, 1);
        horizontalLayout->setStretch(3, 1);

        verticalLayout->addLayout(horizontalLayout);

        horizontalLayout_3 = new QHBoxLayout();
        horizontalLayout_3->setSpacing(6);
        horizontalLayout_3->setObjectName(QStringLiteral("horizontalLayout_3"));

        verticalLayout->addLayout(horizontalLayout_3);

        tableWidget = new QTableWidget(widget);
        if (tableWidget->columnCount() < 4)
            tableWidget->setColumnCount(4);
        QTableWidgetItem *__qtablewidgetitem = new QTableWidgetItem();
        tableWidget->setHorizontalHeaderItem(0, __qtablewidgetitem);
        QTableWidgetItem *__qtablewidgetitem1 = new QTableWidgetItem();
        tableWidget->setHorizontalHeaderItem(1, __qtablewidgetitem1);
        QTableWidgetItem *__qtablewidgetitem2 = new QTableWidgetItem();
        tableWidget->setHorizontalHeaderItem(2, __qtablewidgetitem2);
        QTableWidgetItem *__qtablewidgetitem3 = new QTableWidgetItem();
        tableWidget->setHorizontalHeaderItem(3, __qtablewidgetitem3);
        tableWidget->setObjectName(QStringLiteral("tableWidget"));
        tableWidget->setStyleSheet(QLatin1String("QTableWidget {\n"
"    background-color: #f5f5f5;\n"
"    border: 1px solid #ccc;\n"
"    selection-background-color: #b3d4fc;\n"
"    selection-color: #000;\n"
"}\n"
"\n"
"QTableWidget::item {\n"
"    padding: 5px;\n"
"}\n"
"\n"
"QTableWidget::item:selected {\n"
"    background-color: #82aaff;\n"
"    color: #fff;\n"
"}\n"
"\n"
"QTableWidget::item:focus {\n"
"    background-color: #b3d4fc;\n"
"    color: #000;\n"
"}\n"
"\n"
"QTableWidget::header {\n"
"    background-color: #e5e5e5;\n"
"    border: none;\n"
"    border-bottom: 1px solid #ccc;\n"
"    font-weight: bold;\n"
"    padding: 5px;\n"
"}\n"
"\n"
"QTableWidget QHeaderView::section:horizontal {\n"
"    background-color: #e5e5e5;\n"
"    border: none;\n"
"    border-right: 1px solid #ccc;\n"
"    padding: 5px;\n"
"}\n"
"\n"
"QTableWidget QHeaderView::section:vertical {\n"
"    background-color: #e5e5e5;\n"
"    border: none;\n"
"    border-bottom: 1px solid #ccc;\n"
"    padding: 5px;\n"
"}\n"
"\n"
"QTableWidget::horizontalScrollBar {\n"
"    background-"
                        "color: #f5f5f5;\n"
"    height: 10px;\n"
"}\n"
"\n"
"QTableWidget::horizontalScrollBar::handle {\n"
"    background-color: #ccc;\n"
"    border-radius: 5px;\n"
"}\n"
"\n"
"QTableWidget::verticalScrollBar {\n"
"    background-color: #f5f5f5;\n"
"    width: 10px;\n"
"}\n"
"\n"
"QTableWidget::verticalScrollBar::handle {\n"
"    background-color: #ccc;\n"
"    border-radius: 5px;\n"
"}"));

        verticalLayout->addWidget(tableWidget);

        MainWindow->setCentralWidget(centralWidget);
        menuBar = new QMenuBar(MainWindow);
        menuBar->setObjectName(QStringLiteral("menuBar"));
        menuBar->setGeometry(QRect(0, 0, 600, 17));
        MainWindow->setMenuBar(menuBar);
        mainToolBar = new QToolBar(MainWindow);
        mainToolBar->setObjectName(QStringLiteral("mainToolBar"));
        MainWindow->addToolBar(Qt::TopToolBarArea, mainToolBar);
        statusBar = new QStatusBar(MainWindow);
        statusBar->setObjectName(QStringLiteral("statusBar"));
        MainWindow->setStatusBar(statusBar);

        retranslateUi(MainWindow);

        QMetaObject::connectSlotsByName(MainWindow);
    } // setupUi

    void retranslateUi(QMainWindow *MainWindow)
    {
        MainWindow->setWindowTitle(QApplication::translate("MainWindow", "MainWindow", Q_NULLPTR));
        label_2->setText(QApplication::translate("MainWindow", "\350\267\257\345\276\204\357\274\232", Q_NULLPTR));
        label_path->setText(QString());
        pushButton_up_catalog->setText(QApplication::translate("MainWindow", "\344\270\212\344\270\200\347\272\247", Q_NULLPTR));
        pushButton_update->setText(QApplication::translate("MainWindow", "\346\225\260\346\215\256\345\220\214\346\255\245", Q_NULLPTR));
        QTableWidgetItem *___qtablewidgetitem = tableWidget->horizontalHeaderItem(0);
        ___qtablewidgetitem->setText(QApplication::translate("MainWindow", "file", Q_NULLPTR));
        QTableWidgetItem *___qtablewidgetitem1 = tableWidget->horizontalHeaderItem(1);
        ___qtablewidgetitem1->setText(QApplication::translate("MainWindow", "size", Q_NULLPTR));
        QTableWidgetItem *___qtablewidgetitem2 = tableWidget->horizontalHeaderItem(2);
        ___qtablewidgetitem2->setText(QApplication::translate("MainWindow", "type", Q_NULLPTR));
        QTableWidgetItem *___qtablewidgetitem3 = tableWidget->horizontalHeaderItem(3);
        ___qtablewidgetitem3->setText(QApplication::translate("MainWindow", "size2", Q_NULLPTR));
    } // retranslateUi

};

namespace Ui {
    class MainWindow: public Ui_MainWindow {};
} // namespace Ui

QT_END_NAMESPACE

#endif // UI_MAINWINDOW_H
