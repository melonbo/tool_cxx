#ifndef WIDGET_H
#define WIDGET_H

#include <QWidget>
#include <QKeyEvent>
#include <QThread>
#include <QList>
#include "FtpDownloader.h"
#include "MulticastDiscovery.h"
#include "ConfigManager.h"

namespace Ui {
class Widget;
}

class Widget : public QWidget
{
    Q_OBJECT

public:
    explicit Widget(QWidget *parent = nullptr);
    ~Widget();

private slots:
    void on_pushButton_start_download_clicked();
    void on_pushButton_stop_download_clicked();
    void on_checkBox_discovery_stateChanged(int state);

    void onDownloadLog(QString log);
    void onServerDiscovered(QString ip);
    void onDownloadFinished(QString ip, bool success);

protected:
    void keyPressEvent(QKeyEvent *event) override;

private:
    Ui::Widget *ui;
    ConfigManager* m_configManager;
    MulticastDiscovery* m_discovery;
    QList<FtpDownloader*> m_downloaders;
    QStringList m_serverList;
    int m_downloadingCount;
    bool m_isDownloading;

    void initUI();
    void loadConfig();
    void saveConfig();
    void startDownloadFromServers();
    void stopAllDownloads();
    void updateDownloadButtonState();
    QStringList getRemotePaths();
    QStringList getServerIPs();
};

#endif // WIDGET_H
