#ifndef MAINWINDOW_H
#define MAINWINDOW_H

#include <QMainWindow>
#include <QPointer>
#include <QThread>
#include "SShClient.h"

QT_BEGIN_NAMESPACE
namespace Ui {
class MainWindow;
}
QT_END_NAMESPACE

class MainWindow : public QMainWindow
{
    Q_OBJECT

public:
    MainWindow(QWidget *parent = nullptr);
    ~MainWindow();

    void initsshClient();
    void keyPressEvent(QKeyEvent *event) override;
    void connectToClient(const QString &host, const QString &username, const QString &password);
    void connectToNextHost();  // 连接下一个主机
    void resetIPList();        // 重置IP列表
    void saveMessageToFile();  // 保存消息到文件
    void copyFile();

private slots:
    void on_pushButton_clicked();

    void on_comboBox_currentTextChanged(const QString &arg1);

private:
    Ui::MainWindow *ui;
    QString commandOutput;
    SshClient *sshClient = nullptr;
    QThread *sshThread = nullptr;
    int m_commandCount = 0;
    QString m_pendingCommand;  // 待执行的命令
    QStringList m_hostList;    // 待连接的主机列表
    int m_currentHostIndex = -1;  // 当前连接的主机索引
    QString project;
    QString trainNo;
    QString platform = "a9";
};
#endif // MAINWINDOW_H
