/********************************************************************************
** Form generated from reading UI file 'widget.ui'
**
** Created by: Qt User Interface Compiler version 5.12.0
**
** WARNING! All changes made in this file will be lost when recompiling UI file!
********************************************************************************/

#ifndef UI_WIDGET_H
#define UI_WIDGET_H

#include <QtCore/QVariant>
#include <QtWidgets/QApplication>
#include <QtWidgets/QCheckBox>
#include <QtWidgets/QGridLayout>
#include <QtWidgets/QLabel>
#include <QtWidgets/QLineEdit>
#include <QtWidgets/QPushButton>
#include <QtWidgets/QTextBrowser>
#include <QtWidgets/QVBoxLayout>
#include <QtWidgets/QWidget>

QT_BEGIN_NAMESPACE

class Ui_Widget
{
public:
    QWidget *verticalLayoutWidget;
    QVBoxLayout *verticalLayout;
    QGridLayout *gridLayout;
    QLabel *label;
    QLineEdit *lineEdit_ftp_addr;
    QLineEdit *lineEdit_download_path;
    QCheckBox *checkBox_ip_all;
    QPushButton *pushButton_start_download;
    QLabel *label_2;
    QTextBrowser *textBrowser;

    void setupUi(QWidget *Widget)
    {
        if (Widget->objectName().isEmpty())
            Widget->setObjectName(QString::fromUtf8("Widget"));
        Widget->resize(600, 400);
        verticalLayoutWidget = new QWidget(Widget);
        verticalLayoutWidget->setObjectName(QString::fromUtf8("verticalLayoutWidget"));
        verticalLayoutWidget->setGeometry(QRect(10, 10, 581, 381));
        verticalLayout = new QVBoxLayout(verticalLayoutWidget);
        verticalLayout->setSpacing(6);
        verticalLayout->setContentsMargins(11, 11, 11, 11);
        verticalLayout->setObjectName(QString::fromUtf8("verticalLayout"));
        verticalLayout->setContentsMargins(0, 0, 0, 0);
        gridLayout = new QGridLayout();
        gridLayout->setSpacing(6);
        gridLayout->setObjectName(QString::fromUtf8("gridLayout"));
        label = new QLabel(verticalLayoutWidget);
        label->setObjectName(QString::fromUtf8("label"));

        gridLayout->addWidget(label, 3, 0, 1, 1);

        lineEdit_ftp_addr = new QLineEdit(verticalLayoutWidget);
        lineEdit_ftp_addr->setObjectName(QString::fromUtf8("lineEdit_ftp_addr"));

        gridLayout->addWidget(lineEdit_ftp_addr, 2, 2, 1, 1);

        lineEdit_download_path = new QLineEdit(verticalLayoutWidget);
        lineEdit_download_path->setObjectName(QString::fromUtf8("lineEdit_download_path"));

        gridLayout->addWidget(lineEdit_download_path, 3, 2, 1, 1);

        checkBox_ip_all = new QCheckBox(verticalLayoutWidget);
        checkBox_ip_all->setObjectName(QString::fromUtf8("checkBox_ip_all"));

        gridLayout->addWidget(checkBox_ip_all, 2, 4, 1, 1, Qt::AlignHCenter);

        pushButton_start_download = new QPushButton(verticalLayoutWidget);
        pushButton_start_download->setObjectName(QString::fromUtf8("pushButton_start_download"));

        gridLayout->addWidget(pushButton_start_download, 3, 4, 1, 1);

        label_2 = new QLabel(verticalLayoutWidget);
        label_2->setObjectName(QString::fromUtf8("label_2"));

        gridLayout->addWidget(label_2, 2, 0, 1, 1);


        verticalLayout->addLayout(gridLayout);

        textBrowser = new QTextBrowser(verticalLayoutWidget);
        textBrowser->setObjectName(QString::fromUtf8("textBrowser"));

        verticalLayout->addWidget(textBrowser);


        retranslateUi(Widget);

        QMetaObject::connectSlotsByName(Widget);
    } // setupUi

    void retranslateUi(QWidget *Widget)
    {
        Widget->setWindowTitle(QApplication::translate("Widget", "Widget", nullptr));
        label->setText(QApplication::translate("Widget", "\344\270\213\350\275\275\350\267\257\345\276\204\357\274\232", nullptr));
        lineEdit_ftp_addr->setText(QApplication::translate("Widget", "172.16.43.21", nullptr));
        lineEdit_download_path->setText(QApplication::translate("Widget", "/userdata/log", nullptr));
        checkBox_ip_all->setText(QApplication::translate("Widget", "\345\205\250\351\203\250", nullptr));
        pushButton_start_download->setText(QApplication::translate("Widget", "\344\270\213\350\275\275", nullptr));
        label_2->setText(QApplication::translate("Widget", "FTP\345\234\260\345\235\200\357\274\232", nullptr));
    } // retranslateUi

};

namespace Ui {
    class Widget: public Ui_Widget {};
} // namespace Ui

QT_END_NAMESPACE

#endif // UI_WIDGET_H
